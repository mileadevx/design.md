import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { getClientIp } from '../rate-limit';

export const SESSION_COOKIE = 'designmd_session';
export const SESSION_TTL_SECONDS = 86_400;
export const AUTH_RATE_LIMIT = 10;
export const AUTH_RATE_WINDOW_MS = 60_000;
const AUTH_RATE_MAX_KEYS = 1024;
function secret(): string | undefined {
  const value = process.env.DESIGNMD_ACCESS_TOKEN;
  return value && value.length >= 32 ? value : undefined;
}
function equal(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
function sign(payload: string, key: string): string {
  return createHmac('sha256', key).update(payload).digest('hex');
}
export function authorized(req: Request): boolean {
  const key = secret();
  if (!key) return false;
  const expected = 'Basic ' + Buffer.from('designmd:' + key).toString('base64');
  return equal(req.headers.get('authorization') ?? '', expected);
}
export function unauthorized(): Response {
  return new Response('Authentication required', {
    status: 401, headers: { 'www-authenticate': 'Basic realm="designmd", charset="UTF-8"', 'cache-control': 'no-store' },
  });
}
export function tooManyRequests(retryAfter: number): Response {
  return new Response('Too many authentication attempts', {
    status: 429, headers: { 'retry-after': String(retryAfter), 'cache-control': 'no-store' },
  });
}
export function publicOrigin(): string | null {
  try {
    const url = new URL(process.env.DESIGNMD_PUBLIC_ORIGIN ?? '');
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(url.hostname))) return null;
    return url.origin;
  } catch { return null; }
}
export function newSession(): string {
  const key = secret();
  if (!key) throw new Error('Access token not configured');
  const iat = Math.floor(Date.now() / 1000);
  const payload = `${randomBytes(32).toString('hex')}.${iat}.${iat + SESSION_TTL_SECONDS}`;
  return payload + '.' + sign(payload, key);
}
export function validSession(value: string | undefined): string | null {
  const key = secret();
  if (!key || !value) return null;
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  const [id, iat, exp, signature] = parts;
  if (!/^[a-f0-9]{64}$/.test(id) || !/^[0-9]{1,12}$/.test(iat) || !/^[0-9]{1,12}$/.test(exp) || !/^[a-f0-9]{64}$/.test(signature)) return null;
  if (!equal(signature, sign(`${id}.${iat}.${exp}`, key))) return null;
  // iat/exp are inside the signature, but expiry must still be enforced here: a stale cookie is no longer a session.
  return Number(exp) * 1000 > Date.now() ? id : null;
}
function cookie(req: Request, name: string): string | undefined {
  let found: string | undefined;
  for (const part of (req.headers.get('cookie') ?? '').split(';')) {
    const at = part.indexOf('=');
    if (at < 0) continue;
    const key = part.slice(0, at).trim();
    if (!key || key !== name) continue;
    // Duplicate names are ambiguous between proxies and the app; fail closed instead of picking one.
    if (found !== undefined) return undefined;
    found = part.slice(at + 1).trim();
  }
  return found;
}
export function requestOwner(req: Request): string | null {
  return validSession(cookie(req, SESSION_COOKIE));
}
const windows = new Map<string, { count: number; reset: number }>();
export function authRateLimit(req: Request): { ok: boolean; retryAfter: number } {
  const key = getClientIp(req);
  const now = Date.now();
  const existing = windows.get(key);
  if (!existing || existing.reset <= now) {
    if (!existing && windows.size >= AUTH_RATE_MAX_KEYS) {
      for (const [k, w] of windows) if (w.reset <= now) windows.delete(k);
      // Saturated table: deny rather than admit the key that filled it.
      if (windows.size >= AUTH_RATE_MAX_KEYS) return { ok: false, retryAfter: Math.ceil(AUTH_RATE_WINDOW_MS / 1000) };
    }
    windows.set(key, { count: 1, reset: now + AUTH_RATE_WINDOW_MS });
    return { ok: true, retryAfter: 0 };
  }
  if (existing.count >= AUTH_RATE_LIMIT) return { ok: false, retryAfter: Math.max(1, Math.ceil((existing.reset - now) / 1000)) };
  existing.count++;
  return { ok: true, retryAfter: 0 };
}
export function resetAuthRateLimit(): void { windows.clear(); }
export function allowedOrigin(req: Request): boolean {
  const origin = publicOrigin();
  return origin !== null && req.headers.get('origin') === origin;
}
