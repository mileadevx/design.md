# Build baseline — local LFS materialization

## Symptom (initial)
`pnpm build` → EXIT=1
```
./app/layout.tsx
Module not found: Can't resolve 'next/font/local/target.css'
unexpected data version  |  Execution of get_font_fallbacks failed
```

## Root cause
`public/pixelfont.woff2` in this working copy was a **130-byte Git LFS pointer**,
not a font:
```
version https://git-lfs.github.com/spec/v1
oid sha256:04f9cf917a824370c77fecbd743c99d0b3dfd2c6c906de959996ac6f7fb343b3
size 28616
```
`git-lfs` is not installed on this host, so checkout left every `*.woff2`,
`*.png`, `*.webp` as a pointer (`.gitattributes` routes all three through LFS).
`localFont()` handed those ASCII bytes to fontkit, which rejected them; Next's
Rust resolver re-threw as `unexpected data version` while synthesising the
generated virtual module `next/font/local/target.css`.

Not a Node-version issue (v24.19.0 vs CI's 22), not a duplicate-Next issue
(exactly one `next@16.2.6`; `geist@1.7.0` peer-depends on it).

## Resolution
Materialized the LFS object via the GitHub batch API; SHA-256 of the downloaded
blob equals the pointer's `oid` exactly, and the file now begins `wOF2`.

## Result
`pnpm build` → **EXIT=0**, compiled in 2.2s, TypeScript 3.9s, 16/16 static
pages generated, all routes emitted.

## Status
**No repository change required.** `.github/workflows/ci.yml` already sets
`lfs: true` on `actions/checkout` (lines 32-38) with a comment naming this exact
dependency. The failure was local-environment-only.

Recorded as a **pre-existing environment artifact**, not a defect and not part
of the P0/P1 backlog.
