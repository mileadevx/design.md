# Network policy

Allowed flows, enforcement points, configuration, deployment-specific denials,
and rollback for the restricted egress model.

- Baseline commit: `2bfc6a1562745ceca0dad759349cea2b9cb978e8`
- Environment of record: `Darwin arm64`, Node `v24.19.0`, pnpm `9.15.0` (Corepack),
  Next.js `16.4.6`
- **Committed state.** The controls described here are committed on `main` as
  `security: remediate P0/P1 findings`, on top of baseline `2bfc6a1`. Cite the
  file and line, not a SHA, so this document survives rebases and squashes.

> **Read this first.** The controls below are implemented and unit-tested. They
> are **not** independently validated: this host cannot create a network
> namespace, boot the container, drop capabilities, introspect seccomp, or
> capture packets. Per `FINDINGS.md` `R-06` and `SECURITY-VALIDATION.md`
> "Coverage boundaries", release remains **NO-GO**. Nothing in this repository
> is `FIXED-VERIFIED` for network isolation, Chromium sandboxing, or firewall
> behaviour.

## 1. What this policy defends against

The extractor takes an arbitrary user-supplied URL and makes the server fetch
and render it. That is a server-side request forgery primitive by construction.
The policy therefore does not try to decide which URLs are "safe" in the
abstract; it constrains **who can reach what address**, in two independent
layers, such that a policy bypass in the browser still cannot reach a
non-public destination.

Assets in scope:

| Asset | Why it matters |
| --- | --- |
| The host's loopback and link-local services | Unauthenticated admin/DB endpoints, cloud metadata |
| The private LAN and container bridge networks | Lateral movement into neighbouring containers |
| The application's own credentials (`DESIGNMD_ACCESS_TOKEN`) | Never reachable from browser context |
| Tenant isolation in the output root | Cross-session artifact reads |

Trust boundaries, outermost first:

1. HTTP ingress — `proxy.ts`, `lib/security/auth.ts`, `lib/security/input.ts`.
2. Process/container boundary — `Dockerfile`, `compose.yaml`.
3. Egress boundary A — the HTTPS `CONNECT` proxy, `security/egress-proxy.mjs`.
4. Egress boundary B — the browser launch and context policy,
   `lib/engine/safe-browser.ts`.
5. Filesystem boundary — `lib/security/artifacts.ts`, `lib/security/jobs.ts`,
   `lib/security/quota.ts`.

Boundary 4 is deliberately **not** trusted as a firewall. A Chromium route
handler sees only the requests Chromium chooses to surface; a `CONNECT` tunnel
is opaque TLS, and a compromised renderer can issue traffic the handler never
observes. Boundaries 3 and 2 are the ones that must hold. Boundary 4 exists to
remove the easy paths (QUIC, WebRTC, WebSocket, service workers, downloads) and
to make accidental direct connections fail loudly rather than silently.

## 2. Allowed flows

There is exactly one permitted outbound flow from the extractor:

```
app / worker  --HTTP CONNECT host:443-->  egress proxy  --TLS-->  public host:443
```

Everything else is denied. Explicitly:

| Flow | State |
| --- | --- |
| Plain HTTP (`http://` or a non-`CONNECT` request to the proxy) | Denied. Proxy answers `405` on every non-`CONNECT` request. |
| `CONNECT` to any port other than `443` | Denied. `parseAuthority` requires a literal `:443`. |
| `CONNECT` to a resolved private / loopback / link-local / CGNAT / multicast / reserved address | Denied. See §4. |
| Any host with no DNS answer, or a mixed answer set containing one denied address | Denied. See §4. |
| Non-`https` scheme, credentials in the URL, or a non-443 port, at the browser layer | Denied with `blockedbyclient`. See §3. |
| Non-`GET`/`HEAD` request from browser context | Denied with `blockedbyclient`. See §3. |
| WebSocket from browser context | Closed unconditionally. |
| Service worker registration, download, or browser permission grant | Denied by context options. |
| Inbound access to the proxy from any interface other than the configured bind address | Denied by bind default (loopback). See §7. |
| DNS over anything but the proxied path | No path exists: the browser has no non-proxied egress, and the proxy resolves. |

Two consequences worth stating plainly:

- **The proxy resolves; the browser does not.** Chromium is configured with a
  proxy and `bypass: '<-loopback>'`, so it cannot exempt loopback from
  proxying. Name resolution happens inside `egress-proxy.mjs`, which then
  connects to the **validated numeric address** — never the hostname — so a
  second resolution cannot be steered to a different address (DNS rebinding).
- **There is no direct-connection fallback.** A missing or malformed
  `DESIGNMD_EGRESS_PROXY` throws at launch (§3). The service does not degrade
  to unrestricted browsing; it stops extracting.

## 3. Browser-side enforcement — `lib/engine/safe-browser.ts`

55 lines. This is the **sole** Playwright launch path; every browser in the
codebase is created through `launchSafeBrowser` / `safeContext`. Any new
browser must use it, or it is outside this policy.

### Launch (`launchSafeBrowser`)

| Control | Value | Reason |
| --- | --- | --- |
| Proxy requirement | `DESIGNMD_EGRESS_PROXY` must be set | Missing config throws `Restricted egress proxy is required`. Fail closed, not open. |
| Proxy URL shape | scheme `http:`, explicit port, no username, no password, no path (`/` only), no query, no fragment | Rejects `https:`, credential-carrying, and path-confusing proxy URLs. Anything else throws `Invalid egress proxy configuration`. |
| Sandbox | `chromiumSandbox: true`, unconditional | Never relaxed. `--no-sandbox` is not an accepted remedy; see P0-03. |
| Loopback bypass | `proxy.bypass: '<-loopback>'` | Stops Chromium from exempting loopback/`localhost` from the proxy. |
| QUIC | `--disable-quic` | HTTP/3 over UDP would bypass a `CONNECT` proxy. |
| WebRTC | `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` | Stops the renderer opening non-proxied UDP. |
| Child env | only `PATH`, `HOME=/tmp`, `TMPDIR=/tmp` | No app secret, no token, no cloud credential reaches the browser process environment. |
| Launch timeout | `15_000` ms | Bounds a hung launch. |
| Absolute browser lifetime | `180_000` ms via an `unref`'d timer | No browser outlives its job. |
| Cancellation | `AsyncLocalStorage<AbortSignal>` (`withBrowserSignal`) | An aborted request closes the browser. Listener removed on `disconnected` so a long-lived job cannot leak handlers. |
| Abort race | Re-checks `signal.aborted` after launch and closes | Prevents returning a browser to an already-cancelled job. |

### Context (`safeContext`)

| Control | Value |
| --- | --- |
| `ignoreHTTPSErrors` | `false`, set **after** the caller's options spread, so a caller cannot override it |
| `serviceWorkers` | `'block'` |
| `acceptDownloads` | `false` |
| `permissions` | `[]` |
| `javaScriptEnabled` | `!offline` — JS on for real extraction, off for proof rendering |
| Default timeout | `10_000` ms |
| Navigation timeout | `30_000` ms |
| Route handler | Aborts with `blockedbyclient` unless the request is `https:`, has no credentials, uses no port or `443`, and is `GET`/`HEAD`; also aborts everything when `offline` is set |
| WebSocket | `routeWebSocket('**/*', ws => ws.close())` |

`isHttpsUrl()` applies the same port rule as the proxy (`url.port === '' || url.port === '443'`) so a request that satisfies one layer satisfies the other.

## 4. Proxy-side enforcement — `security/egress-proxy.mjs`

127 lines. This is the layer that must hold. It is a `CONNECT`-only HTTPS
forwarder with a fail-closed deny list and address pinning.

### Request admission

1. Plain HTTP to the proxy → `405`, connection closed. No HTTP forwarding exists.
2. `parseAuthority(req.url)`:
   - must be a string, length ≤ 300;
   - must match `^(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+):443$` — **port 443 is mandatory**,
     so `host:8443` and `host` both fail with `HTTPS port 443 required`;
   - brackets stripped, one trailing dot stripped;
   - a non-IP host must contain a dot, and its final label must not be
     `localhost`, `local`, `internal`, `test`, `invalid`, `onion`, `home`, or
     `arpa` → `Destination denied`.
3. `resolvePublic(host)`:
   - literal IPs skip resolution and are checked directly;
   - otherwise `boundedLookup` runs `lookup(host, {all: true, verbatim: true})`
     raced against a `DESIGNMD_DNS_TIMEOUT_MS` timer (default `5000`), with the
     timer cleared in `finally`;
   - an empty answer set, a `publicAddress` denial for **any** answer, or a
     family inconsistency (`a.family !== net.isIP(a.address)`) rejects the whole
     host. **One denied answer in a mixed response denies the entire name** —
     there is no "pick the good answer" path.

### `publicAddress(ip)` — the deny set

Built with `net.BlockList`. Denied IPv4 ranges:

```
0.0.0.0/8        10.0.0.0/8       100.64.0.0/10    127.0.0.0/8
169.254.0.0/16   172.16.0.0/12    192.0.0.0/24     192.0.2.0/24
192.88.99.0/24   192.168.0.0/16   198.18.0.0/15    198.51.100.0/24
203.0.113.0/24   224.0.0.0/4      240.0.0.0/4
```

IPv6 requires membership in `globalV6 = 2000::/3` (global unicast) **and**
non-membership in the denied set, which additionally contains:

```
2001::/23        2001:db8::/32    2002::/16        3fff::/20
```

Address families other than 4 and 6 return `false` — fail closed on anything
unrecognised (including the `::ffff:` mapped forms being resolved on the IPv4
list via `parseDenyCidrs`).

`parseDenyCidrs(DESIGNMD_DENY_CIDRS)` is the extension point for
deployment-specific ranges (§8). Each comma-separated entry is validated
against the v4 or v6 CIDR shape, re-validated through `net.isIP`, and
prefix-length bounded (≤32 / ≤128). **A malformed entry throws at startup.**
Silently skipping a deny entry would widen the allowlist, so the process
refuses to start instead.

### Tunnel limits

| Limit | Value |
| --- | --- |
| `server.maxConnections` | `128` |
| Concurrent tunnels | `64`; excess gets `403` immediately |
| Absolute tunnel lifetime | `60_000` ms |
| Idle timeout (client and upstream) | `20_000` ms |
| Bytes per tunnel, both directions combined | `25 * 1024 * 1024`; the meter is attached to both pipes and also meters the buffered `CONNECT` head |

`cleanup()` is idempotent behind a `released` flag: it decrements the active
count, clears the absolute timer, and destroys upstream. It runs on client
`close`, on upstream `error`, and on upstream `close`, so a tunnel cannot leak
a slot.

After the DNS await resolves, the client is re-checked for `destroyed` before
any socket is opened. The upstream socket is then created with
`net.connect({ host: target.address, port: 443, family: target.family })` —
**the validated numeric address, never the hostname**.

Any throw inside the `CONNECT` handler reaches `catch { reject(); }`:
`HTTP/1.1 403 Forbidden`, connection closed, **no error text returned to the
client**. A denial is not an oracle for what exists behind the proxy.

### Bind defaults

`parseBindAddress(DESIGNMD_EGRESS_BIND)` defaults to **`127.0.0.1`** and accepts
only a literal IP — hostnames are rejected because a name could resolve to a
different interface than the operator believes they bound. `parsePort(DESIGNMD_EGRESS_PORT)`
defaults to `8081`, accepts **digits only** (`1e4`, `0x1f`, and `80.5` are
excluded) in `1..65535`.

The default is loopback so that a bare `node security/egress-proxy.mjs` is not
reachable from another host. Compose opts in to a wider bind explicitly,
because `app` resolves the proxy by service name across the isolated bridge
network. That opt-in is a deployment decision and must be reviewed with the
firewall rules — see `FINDINGS.md` `R-06` and §10.

## 5. Host and URL rules — `lib/security/input.ts`

Application-level policy, applied before any browser is created. Enforced at
ingress and again in the CLI path; the proxy is the backstop, not the first
line.

| Function | Rule |
| --- | --- |
| `canonicalizePublicUrl` | Single-URL canonicalisation and host policy for ingress |
| `canonicalizePublicUrls` | List form, bounded count |
| `parseExtraction` | Request allowlist; rejects `noInteraction === false` so the unsafe-interaction path is unreachable from the API |
| `redactUrl` | Removes credentials, query, and fragment; keeps host and path. Never throws — returns `<invalid-url>` / `<empty-url>` |
| `bodyReadDeadlineMs` | Ingress body-read deadline |
| `readSmallJson` | 8 KiB cap plus a `Promise.race` deadline |

`lib/url-resolver.ts` (183 lines) holds resolution and canonicalisation used by
the crawler; it has its own suite at `lib/__tests__/url-resolver.test.ts`.

**`redactUrl` is a credential redactor, not a host hider.** It deliberately
keeps the host and path, so redacted logs still disclose the destination
hostname. That is a recorded residual (`FINDINGS.md` `R-02`, `R-03`), not an
oversight.

## 6. Configuration reference

Eleven variables make up the whole network surface. Defaults are as implemented,
verified in source.

| Variable | Default | Effect |
| --- | --- | --- |
| `DESIGNMD_EGRESS_PROXY` | **none — required** | Proxy URL for the browser. Absent ⇒ launch throws. Must be `http:` with an explicit port and no credentials/path/query/fragment. |
| `DESIGNMD_EGRESS_BIND` | `127.0.0.1` | Proxy listen address. Literal IP only; hostnames throw. |
| `DESIGNMD_EGRESS_PORT` | `8081` | Proxy listen port. Digits only, `1..65535`. |
| `DESIGNMD_DENY_CIDRS` | empty | Extra denied ranges, comma-separated. Malformed entry throws at startup. |
| `DESIGNMD_DNS_TIMEOUT_MS` | `5000` | Per-lookup bound in the proxy. |
| `DESIGNMD_ACCESS_TOKEN` | none | Session/auth secret. Never exposed to browser context (env is pruned). |
| `DESIGNMD_PUBLIC_ORIGIN` | none | Origin allowlist for the HTTP ingress. |
| `DESIGNMD_BODY_READ_DEADLINE_MS` | see `bodyReadDeadlineMs` | Ingress body-read deadline. |
| `DESIGNMD_STATE_DIR` | `<cwd>/.designmd-state` | Admission/rate-limit state root. |
| `DESIGNMD_OUTPUT_DIR` | `<cwd>/output` | Artifact root. |
| `DESIGNMD_UNSAFE_INTERACTION` | unset | Dead legacy token, read by no code. `parseExtraction` throws on `noInteraction === false`, so the interactive path is unreachable regardless. |

Operational limits enforced by `lib/security/jobs.ts` and `lib/security/quota.ts`
(the same numbers appear in `SECURITY-VALIDATION.md`):

| Limit | Value |
| --- | --- |
| Job TTL | 24 h |
| Bytes per job | 128 MiB (`MAX_JOB_BYTES`, checked **before** each write) |
| Total bytes across jobs | 768 MiB |
| Concurrent jobs | 12 (one in-process at a time) |
| State file cap | 64 KiB |
| Prune interval | 10 min |
| Stale lock threshold | 10 s |

`MAX_JOB_BYTES` is declared in both `jobs.ts` and `quota.ts` — a deliberate
duplication to avoid an import cycle (`REASONING.md` L-03). They must stay in
sync.

## 7. Deployment-specific denied ranges

Any address range that is public per IANA but routes internally for a given
deployment must be added to `DESIGNMD_DENY_CIDRS`. The proxy's built-in list
covers the IANA special-purpose registries; it cannot know that, for example, a
`203.0.113.0/24`-style block or a corporate allocation is reachable inside your
network.

Typical entries:

```bash
# Ranges that are globally routable but terminate inside your estate.
DESIGNMD_DENY_CIDRS="<your-corp-range>/16,<your-cloud-vpc-range>/12"
```

Guidance:

- Add **whole allocations**, not individual hosts.
- IPv6 is default-deny outside `2000::/3`; add internal `2000::/3` allocations
  explicitly — they are *not* covered by the built-in list.
- A malformed entry stops the proxy at startup. Validate before you deploy;
  this is intentional, and must not be relaxed to "log and continue".
- Do not put real private addresses or credentials in this repository. Keep
  the concrete list in the deployment environment only.
- Compose and the container must be re-reviewed whenever this list changes:
  a wider bind plus a narrower deny list is a policy regression.

## 8. Test environment

Unit and static coverage (runs on this host):

| Suite | Command | Result of record |
| --- | --- | --- |
| Proxy policy | `node --test security/*.test.mjs` | 9/9 pass |
| URL/host policy | `corepack pnpm exec vitest run lib/security/__tests__/url-policy.test.ts` | part of the 647 |
| Resolution | `corepack pnpm exec vitest run lib/__tests__/url-resolver.test.ts` | part of the 647 |

The proxy suite exercises `parseDenyCidrs`, `parseBindAddress`, `parsePort`,
`publicAddress`, `resolvePublic`, `parseAuthority`, and `createProxy` against
table-driven inputs. It does **not** prove firewall behaviour.

Independent validation (required, **not executable here**):

| Test | Needs |
| --- | --- |
| T03 address policy (full matrix) | Linux namespace to assert no socket |
| T05 network boundary | Network namespace, firewall rules, packet capture |
| T06 proxy failure | Ability to stop the proxy and observe no fallback socket |
| T07 TLS | Owned fixture CA and a host that can present an untrusted chain |
| T09 Chromium sandbox | Unprivileged Linux with user namespaces available |
| T21 SSE cancellation (live) | Live browser pair |

Lab requirements, so a Linux runner can pick this up:

1. An isolated network namespace with its own bridge, **plus** a second
   namespace standing in for the host LAN and a container neighbour.
2. A packet capture on the extractor's interfaces during every test, retained
   sanitized.
3. An owned TLS fixture: a CA the runner trusts only in a container built for
   the test, never installed system-wide.
4. A controlled resolver able to return mixed allowed/denied answers and to
   change answers between two lookups of the same name.
5. A public HTTPS fixture that returns a redirect toward a denied endpoint.

Until those exist, the status of every network control in this document is
**`PARTIAL`** and release is **NO-GO** — see `FINDINGS.md` `R-06`. Do not record
these as `NOT-APPLICABLE`; they are blocked, not waived.

## 9. Rollback

If a gate fails, or a policy bypass is suspected:

1. **Stop the service.** Do not leave a partially hardened instance running.
2. **Preserve evidence** before changing anything — logs, `report.html`,
   manifests, packet captures. Copy out; do not edit in place.
3. **Do not restore the unrestricted original crawler as a fallback.** The
   pre-hardening code has no proxy requirement, `ignoreHTTPSErrors` relaxed
   behaviour, and automatic interaction capture. Reverting to it converts a
   failed gate into an open SSRF primitive.
4. Revert to a **previously validated hardened** commit, configuration, and
   image only. If none exists, keep the service offline.
5. Restore the previous `DESIGNMD_*` values as a set. A partial revert that
   widens `DESIGNMD_EGRESS_BIND` while narrowing `DESIGNMD_DENY_CIDRS` is worse
   than either state alone.
6. Rotate any credential that may have been exposed — `DESIGNMD_ACCESS_TOKEN`,
   legacy bypass keys, session material — through the operator process. Never
   print or store a secret in chat, a ledger, or the repository.
7. Re-run the full gate set in `SECURITY-VALIDATION.md` before re-enabling.
8. Fix forward on a new branch. Do not rewrite public history without approval.

`scripts/sbom.mjs` and the SBOM output are not part of the network control
surface and carry no rollback obligation; they are recorded as `R-07` and are
committed with the rest of this remediation.

## 10. Open items

- Independent network, sandbox, and worker-identity validation is **blocked**
  (`R-06`). This is the reason release is NO-GO, and it is the largest single
  gap in this document.
- The proxy's inbound exposure in the Compose topology (explicit non-loopback
  bind across the bridge network) has not been verified against firewall rules
  or observed from a neighbouring container.
- `DESIGNMD_UNSAFE_INTERACTION` has no live reference anywhere in the tree —
  only the row above and this note name it. It is dead configuration: the
  interactive path is unreachable because `parseExtraction` throws when
  `noInteraction === false` (`lib/security/input.ts:53`). The variable should be
  deleted outright; it must never become a reachable bypass.
- Worker credential separation is not implemented: the browser runs under the
  same UID as the app. Env pruning removes the easy path but does not make the
  app token unreadable from a compromised renderer. See P0-03.
