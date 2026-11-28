# REASONING — decision log

Append-only. Never rewrite a past entry; if a decision is superseded, add a new
entry that names the one it replaces.

Each entry records: date, decision, alternatives considered, why, the threat
addressed, the trade-off accepted, the test evidence, and how to roll back.

Scope note: this file explains *why* the tree looks the way it does.
`FINDINGS.md` records *what* was found and its status; `SECURITY-VALIDATION.md`
records *that the gates actually pass*. The baseline is `2bfc6a1` and these
entries ship in the `security: remediate P0/P1 findings` commit. Cite file and
line rather than a SHA, so the entries survive a rebase or squash.

---

## L-01 — 2026-11-27 — Remove the dead popup/dropdown trigger surface (P0-01)

**Decision.** Delete `triggerDropdowns`, `triggerModals`, and the
`triggeredDropdowns` / `triggeredModals` bookkeeping from
`lib/engine/crawl.ts`, drop both fields from `PageData` in
`lib/engine/types.ts`, and delete the now-unused `MAX_MODALS` and
`SAFE_BUTTON_PATTERNS` constants. `lib/engine/crawl.ts` went 805 → 741 lines.

**Alternatives considered.**

1. *Leave the functions in place behind a flag.* Rejected: the flag would be a
   dormant state-changing interaction path. HANDOFF P0-01 asks specifically for
   removed-feature dead code to be cleaned surgically, and SEC-11's requirement
   is that no state-changing interaction path exists at all — a disabled one
   still exists.
2. *Delete only the call sites, keep the function bodies.* Rejected: leaves live,
   importable code that mutates the target page. Unreachable code is not a
   security boundary.
3. *Global lint suppression for the unused-symbol warnings.* Explicitly
   forbidden by P0-01 ("fix diagnostics surgically, no global suppressions").

**Threat addressed.** SEC-11 — automatic clicking and modal/dropdown triggering
caused state-changing requests against the target site. Extraction is supposed
to be passive observation.

**Trade-off.** The extractor no longer discovers content that only appears after
a click. That is the intended posture: a passive extractor under-reports rather
than mutating the target. Recorded as a functional limitation, not a defect.

**Evidence.** `triggerDropdowns`, `triggerModals`, `triggeredDropdowns`, and
`triggeredModals` now have zero references repository-wide. `extract.ts` still
consumes `page.screenshots` (the only reader). `tsc --noEmit` exit 0. Lint went
from 8 warnings to 6 immediately after this change and to 0 after L-02.
`captureScreenshots` and `ignoreHTTPSErrors: false` were verified untouched.

**Rollback.** Re-introduce the two functions from git history — but doing so
re-opens SEC-11 and must not be treated as a safe fallback. Per HANDOFF §10, do
not restore the unrestricted original crawler.

---

## L-02 — 2026-11-27 — Redact `opts.url` and `siteName` in generated DESIGN.md (P0-04 / N-04)

**Decision.** Add `safeMdText()` to `lib/engine/design-md-emit.ts` and apply it at
the two interpolation sinks: the H1 `${siteName}` and the provenance comment
`<!-- Generated: ${date} | Source: ${opts.url} | ... -->`.

**Alternatives considered.**

1. *Reuse `deriveSiteName()`.* Rejected: it derives a display name from the URL,
   which normalises but does not neutralise. It was not written as a sanitizer
   and does not strip `-->`, `<`, or `>`.
2. *Reuse `cssValue()` from `preview-gen.ts` / `report-gen.ts`.* Rejected: that
   function targets a CSS declaration context. A Markdown/HTML-comment context
   needs different escaping, and `-->` inside an HTML comment terminates it.
3. *Drop the provenance line entirely.* Rejected: provenance is part of the
   deliverable's contract and its loss would be an observable behaviour change
   with no security gain over escaping.

**Threat addressed.** SEC-03 / N-04 — CWE-79. An attacker-supplied target URL
containing `-->` could break out of the HTML comment, and `<script>` in a site
name could reach any consumer that renders the Markdown as HTML.

**Trade-off.** Escaping is applied at the sink rather than at the data model, so
a future sink can forget to call `safeMdText`. This is the residual described in
`FINDINGS.md` `R-05`: the durable fix is a versioned runtime schema with
property-specific parsers, which was not attempted. The layered defence
(`cssValue` in the CSS emitters, `safeMdText` here, and the T17 allowlists in
`extract-client.tsx`) is not equivalent to typed validation and must not be
described as such.

**Evidence.** `lib/engine/__tests__/design-md-emit.test.ts` gained a
`generateDesignMd — untrusted-value canaries (T16)` block with three tests;
32/32 pass. The first run **failed 2 of 3**, which is the evidence the canaries
are not vacuous: `safeMdText` neutralised `-->` but let a raw `<script>` through,
and the footer assertion wrongly included the deliberate opening `<!--`. The fix
added `<`/`>` escaping and rewrote the footer assertion to strip the known
prefix and suffix before asserting.

**Rollback.** Remove the two `safeMdText` call sites. Do not remove the tests.

---

## L-03 — 2026-11-27 — Enforce the job byte budget at write time (P0-06 / N-03)

**Decision.** Add `lib/security/quota.ts` exporting `MAX_JOB_BYTES`,
`registerJobRoot`, `unregisterJobRoot`, and `writeArtifact`. `jobs.ts` registers
a job root on admission and unregisters it in `finally`; every engine artifact
writer calls `writeArtifact` instead of `fs.writeFileSync`. Nineteen call sites
across thirteen modules.

**Alternatives considered.**

1. *Keep the post-write `scan()` only.* Rejected: `scan()` runs inside
   `publish()`, i.e. after the bytes are already on disk. A runaway generator
   fills the disk before the check runs. That was the actual gap.
2. *Thread the `admit()` handle through `ExtractOptions`.* Rejected: it would
   change the engine's public option type and require every engine caller,
   including the CLI and offline writers, to obtain a handle they do not have.
   A module-local registry keyed by resolved directory achieves the same
   containment with no interface change.
3. *Put the budget inside `jobs.ts` and import it from the writers.* Rejected:
   `jobs.ts` already imports `quota.ts`, so the reverse import would be a cycle.
4. *Delete oversize artifacts after the fact instead of throwing.* Rejected: the
   write has already happened, so the disk-exhaustion window remains open.

**Threat addressed.** SEC-06 / N-03 — CWE-770. An unbounded per-job write could
exhaust the volume; `MAX_JOB_BYTES` is 128 MiB and `MAX_TOTAL_BYTES` 768 MiB.

**Trade-off.** `MAX_JOB_BYTES` is declared in both `jobs.ts` and `quota.ts`. This
duplication is deliberate — it exists to avoid the import cycle above — and the
two literals must stay in sync (recorded in `FINDINGS.md` Part 6). A second known
limitation: in-place rewrites of `tokens.json` (by `extract.ts`,
`button-cluster.ts`, `strip-dark-screenshots.ts`, `visibility-weight.ts`) are
charged twice. At 128 MiB that is comfortably affordable, and
`quota.test.ts` documents the behaviour rather than hiding it.

**Evidence.** `lib/security/__tests__/quota.test.ts`, 7 tests, 7/7 passing,
**mutation-proven**: replacing the `throw` with a commented no-op produced
4 failed / 3 passed with the visible assertion `expected [Function] to throw an
error`; restoring gave 7/7 again. The over-budget test asserts the file does not
exist (`fs.existsSync(rejected) === false`), so it cannot pass if the throw were
merely moved after the flush. Post-swap: 19 live `writeArtifact(` callers, zero
`raw-data` references, and `fs.writeFileSync(` confined to `jobs.ts` (3 sites,
all `flag: 'wx'`), `rate-limit.ts`, `quota.ts` itself, and test fixtures.

**Rollback.** Revert the thirteen modules to `fs.writeFileSync` and delete
`quota.ts`. `scan()` in `publish()` remains as the last line of defence, so a
rollback degrades to the pre-existing post-write check rather than to no check.

---

## L-04 — 2026-11-27 — Parenthesise `artifactName()` and extend the serve allowlist (N-01, N-02)

**Decision.** Wrap the two allowlist arms of `artifactName()` in parentheses
before applying the dot-segment guard, and grow the `known` set from 10 to 13
entries (`extraction-report.json`, `proof-data.json`, `proof-summary.json`).

**Alternatives considered.**

1. *For the allowlist gap, delete the three artifacts after use.* Rejected after
   tracing every reader: `extraction-report.json` is read by
   `app/api/extract/route.ts:308` and `:572`, `lib/engine/design-md-emit.ts:166`,
   and `lib/engine/diagnostics.ts:51`; `proof-data.json` by
   `app/api/extract/route.ts:585` and `lib/engine/report-gen.ts:626`;
   `proof-summary.json` by `app/scoreboard/page.tsx:91–93`. All three have live
   readers, so deletion would break the product. (Only `raw-data.json` had no
   reader, and it was removed.)
2. *Widen the pattern instead of enumerating.* Rejected: an explicit allowlist is
   the control. Patterns get widened by accident; a set does not.
3. *Leave the precedence bug as a latent risk because no `known` entry currently
   contains `..`.* Rejected: this is exactly the kind of latent escape that
   becomes live the next time someone adds a name, and the guard is free.

**Threat addressed.** N-01 — CWE-22 path traversal in `artifactName()`. Without
the parentheses, `known.has(name) || pattern.test(name)` was evaluated before
`&& !dotSegment`, so a `..` segment in any allowlisted name would have passed
the check and escaped the job root when served. N-02 — CWE-552: three genuinely
generated artifacts were unservable and absent from `manifest.files`.

**Trade-off.** The allowlist is now thirteen hand-maintained names. Adding a new
artifact requires editing `jobs.ts`; forgetting to means it is silently
unservable. That failure mode is deliberately chosen over an over-broad pattern.

**Evidence.** `jobs.ts:19-24` carries the fix with a comment naming the bug.
`lib/security/__tests__/artifacts.test.ts` and `lib/security/__tests__/jobs.test.ts`
(8/8) cover the name check.

**Rollback.** Revert to the unparenthesised expression — but this re-opens N-01
and must not be done to obtain a passing test.

---

## L-05 — 2026-11-27 — Remove Playwright error text from the proof preview path (T22 / N-06)

**Decision.** In `lib/engine/proof.ts` the preview-capture failure path no longer
interpolates `err.message`. It logs the literal `  Preview capture failed` and
throws `new Error('Preview capture failed')`.

**Alternatives considered.**

1. *Run `err.message` through `redactUrl`.* Rejected: Playwright error text is
   not a URL. It can embed the `file://` target, absolute server paths, and
   fragments of page content; redacting it as a URL leaves the rest intact.
2. *Log at debug level instead of error.* Rejected: the text still reaches the
   log sink, and log level is a deployment setting someone will change.
3. *Truncate the message.* Rejected: truncation is not redaction.

**Threat addressed.** N-06 — CWE-532. Error text containing a local path or
target-derived content was written to the server log and, separately, returned
to the caller in the thrown `Error`.

**Trade-off.** Operators lose the underlying Playwright reason for a preview
failure. Accepted: the failure is a single, well-named stage, and the same
information is available to an operator running the proof CLI directly.

**Evidence.** `lib/__tests__/redaction.test.ts` (2 tests). Test 1 locates the
literal, walks back to the enclosing `catch`, and asserts the block contains no
`${`, no `err.message`, and both exact literals. Test 2 scans `proof.ts`,
`extract.ts`, and `crawl.ts` for any `console.` or `throw new Error` line that
interpolates a `url`-named variable without `redactUrl(`. **Full mutation cycle
closed:** planting the pre-redaction block gave `1 failed | 1 passed`, with the
failing assertion reading ``expected '} catch (err) {\n    const msg = err …'
not to contain '${'`` at `redaction.test.ts:21:23`; restoring gave 2/2 again.
Test 1 cannot pass vacuously because its two `toContain` assertions force a
non-empty slice containing the exact literals.

**Rollback.** Restore the interpolating block. Do not.

---

## L-06 — 2026-11-27 — Redact the two live target-URL log leaks in extraction (T22 / N-05)

**Decision.** Wrap `candidate.url` in `redactUrl()` at the two extraction log
sites that emitted it raw (dark-mode fallback messages). The other three sites in
that region already used `redactUrl`.

**Alternatives considered.**

1. *Suppress the log lines.* Rejected: the messages are diagnostically useful
   ("trying next page") and removal makes a real extraction problem invisible.
2. *Log only the hostname.* Rejected: `redactUrl` already keeps host and path and
   strips credentials, query, and fragment — which is the correct level of detail
   and is consistent with the other five sites in the file.

**Threat addressed.** SEC-14 / N-05 — CWE-532. `candidate.url` descends from
`pagesToTry`, which is crawl-derived and therefore redirect-derived. A raw
emission could carry an unapproved host, plus any credentials or query tokens the
target attached.

**Trade-off.** `redactUrl` keeps the host and path. It is a credential/query
redactor, not a host-hiding one, so an internal hostname can still appear in a
log line. Recorded as `R-02` in `FINDINGS.md` alongside the absolute-path logs at
`proof.ts:414` and `:514`.

**Evidence.** `grep` confirms the dark-mode fallback region now routes every
emission through `redactUrl(candidate.url)`. `lib/__tests__/redaction.test.ts`
test 2 covers all three files generically, so a regression at any of them fails
the suite.

**Rollback.** None warranted.

---

## L-07 — 2026-11-27 — Accept the Turbopack whole-project-tracing warning (`R-04`)

**Decision.** Accept the build warning. **No source edit was made.**

**Alternatives considered.**

1. *Add `/*turbopackIgnore: true*/` at each call site.* Rejected as the default.
   The annotation tells Turbopack not to trace that expression, which narrows the
   traced file set. These five files read runtime-chosen job and artifact paths by
   design — that is the product's entire storage model. Narrowing their tracing
   would very likely break production artifact serving in exchange for silencing
   a performance warning.
2. *Statically scope each path to a subfolder, as the warning suggests.* Rejected:
   the paths are chosen per job at runtime from `DESIGNMD_OUTPUT_DIR` /
   `DESIGNMD_STATE_DIR`, which are operator-configurable. There is no static
   subfolder to scope to without removing that configurability.
3. *Fail the build on the warning.* Rejected: it is non-fatal, it does not affect
   correctness, and making it fatal would train operators to bypass the gate.

**Threat addressed.** None directly. This is a build-hygiene and deployment-size
concern, not a security control. It is recorded because a warning that recurs
four times per build and is never explained becomes noise that hides a real one
later.

**Trade-off.** Build output contains four non-fatal warnings. Deployment bundles
may include more files than strictly necessary. If a future deployment hits a
size limit, this is the first thing to revisit — and at that point the correct fix
is a narrower tracing boundary, not an annotation sprinkled on individual calls.

**Where it comes from.** Five files:
`app/api/extract/route.ts`, `app/api/output/[...path]/route.ts`,
`app/scoreboard/page.tsx`, `lib/engine/proof.ts`, `lib/security/jobs.ts`. At least
one import trace was captured verbatim:
`App Route: ./lib/security/jobs.ts → ./app/api/output/[...path]/route.ts`.

**Evidence.** `corepack pnpm build` exits 0 with the full route table and the
warning repeated four times. `FINDINGS.md` `R-04` records the acceptance and
points here.

**Rollback.** N/A — nothing was changed.

---

## L-08 — 2026-11-27 — Add a test-discovery guard rather than trusting the include globs (P0-01)

**Decision.** Add `lib/__tests__/test-discovery.test.ts` asserting that the
`vitest.config.ts` include set declares at least four suites, that every
`.test.ts` on disk is collected by some include glob, and that no include glob is
dead.

**Alternatives considered.**

1. *Trust `vitest.config.ts` after reading it.* Rejected: the config was already
   correct, but nothing prevented a future test file from landing outside the
   globs and being silently skipped. A passing suite that collects 647 of 648
   tests looks identical to a passing suite.
2. *Switch to a single catch-all `**/*.test.ts` glob.* Rejected: `node_modules`,
   `.next`, and `output` would be swept in, and the four-glob structure documents
   which surfaces are covered.

**Threat addressed.** Silent exclusion of security tests. This is a
process-integrity control, not an attack surface: if the trust-boundary suites
stop being collected, every gate would still report green.

**Trade-off.** The test reimplements a small `globToRegExp` for `**` and `*` and
walks the tree skipping `node_modules`, `.next`, `.git`, `output`, and
`.designmd-state`. A pathological directory layout could make it slow; on this
repository it is fast.

**Evidence.** Three assertions pass against the real tree.
**Mutation-proven:** creating `scripts/__fixtures__/orphan.test.ts` produced
`AssertionError: expected [ Array(1) ] to deeply equal []`, naming the orphan,
with 1 failed / 2 passed. Fixture removed; suite green again.

**Rollback.** Delete the test file. The include globs are unchanged by this
decision, so nothing else breaks.

---

## Open decisions not yet taken

These are recorded so they are not lost; none is a security finding.

- **`scripts/` was untracked until this remediation.** The SBOM generator is
  committed with it. Recorded in `FINDINGS.md` Part 6.
- **`scripts/sbom.mjs` is hand-rolled** (see `R-07`). It validates four fields and
  has not been checked against downstream CycloneDX 1.5 tooling. Whether to adopt
  `@cyclonedx/cyclonedx-library` is open.
- **`frameworkLabel` is not passed through `safeMdText()`.** Currently low risk
  because it is internally derived; it becomes a finding if `uiFramework` ever
  proves caller-controllable.
- **`MAX_JOB_BYTES` is duplicated** between `jobs.ts` and `quota.ts` by design
  (see L-03). If a third module needs it, move it to a leaf module instead of
  adding a third copy.
- **Whether to commit the pre-existing 40 modified files together with this
  pass** is open. The user has not asked for a commit, and no commit has been
  made.
