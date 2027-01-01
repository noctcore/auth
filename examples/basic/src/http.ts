// The small HTTP helpers every route module uses: answering, reading a body,
// and turning a flow's refusal into a public error.
import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  enforceNoStore,
  serializeCookie,
  toPublicError,
  type AuthFailure,
  type CookieSpec,
} from '@noctcore/auth';

const STATUS: Record<string, number> = {
  invalid_credentials: 401,
  session_expired: 401,
  rate_limited: 429,
  account_locked: 423,
  fresh_auth_required: 403,
  forbidden: 403,
  email_unverified: 403,
  oauth_account_in_use: 409,
  last_sign_in_method: 409,
  self_target: 403,
  last_admin: 409,
  email_in_use: 409,
  captcha_unavailable: 503,
  invalid_token: 400,
  second_factor_required: 403,
  invalid_second_factor: 403,
  two_factor_enrollment_required: 403,
  action_required: 403,
};

export function failure(res: ServerResponse, result: AuthFailure) {
  const error = toPublicError(result);

  const headers: Record<string, string> = error.retryAfterSeconds
    ? { 'retry-after': String(error.retryAfterSeconds) }
    : {};

  return send(res, STATUS[error.code] ?? 400, { error }, [], headers);
}

/** The refusal of every route that needs a signed-in user. */
export function noSession(res: ServerResponse) {
  return failure(res, { ok: false, code: 'session_expired', reason: 'no_session' });
}

export function notFound(res: ServerResponse) {
  return send(res, 404, { error: { code: 'not_found' } });
}

export function send(
  res: ServerResponse,
  status: number,
  body: unknown,
  cookies: CookieSpec[] = [],
  headers: Record<string, string> = {},
) {
  // Every answer here is about a session or sets a cookie: private, no-store,
  // whatever a caller passes in `headers` (the core's `enforceNoStore`).
  enforceNoStore(res);

  res.writeHead(status, {
    'content-type': 'application/json',
    'referrer-policy': 'no-referrer',
    ...headers,
    ...(cookies.length ? { 'set-cookie': cookies.map(serializeCookie) } : {}),
  });

  res.end(JSON.stringify(body));
}

/** A stand-in origin for resolving a path; it is never sent anywhere. */
const SITE = 'http://site.invalid';

/**
 * Lets a redirect through only if it is a path on this site, or an absolute
 * http(s) URL whose origin is one of `allowedOrigins` (the provider's
 * authorize origins the caller names) and that has no credentials in it. A
 * path is judged the way a browser reads it, so `//evil.com` and `/\evil.com`
 * (and the same with a tab or newline inside) are refused, not taken for
 * paths. Throws otherwise.
 */
export function checkedLocation(location: string, allowedOrigins: readonly string[] = []): string {
  if (/^https?:\/\//iu.test(location)) {
    const { origin, username, password } = new URL(location);

    if (allowedOrigins.includes(origin) && username === '' && password === '') return location;
  } else if (location.startsWith('/') && new URL(location, SITE).origin === SITE) {
    return location;
  }

  throw new Error('Refusing a redirect that is neither a path on this site nor an allowed URL');
}

/**
 * A 302. Every location handed in is fixed, the provider's authorization URL
 * the plugin built and checked, or a return path the plugin checked against
 * its allowlist when the flow started (never a value read from the callback).
 */
export function found(
  res: ServerResponse,
  location: string,
  cookies: CookieSpec[] = [],
  allowedOrigins: readonly string[] = [],
) {
  enforceNoStore(res);

  res.writeHead(302, {
    location: checkedLocation(location, allowedOrigins),
    'referrer-policy': 'no-referrer',
    ...(cookies.length ? { 'set-cookie': cookies.map(serializeCookie) } : {}),
  });

  res.end();
}

/**
 * An HTML page that carries a token in its URL fragment. `Referrer-Policy:
 * no-referrer` keeps the address out of any request the page makes, and the
 * content security policy allows only the page's own inline script (by nonce)
 * and requests back to the same origin. `X-Frame-Options: DENY` is the
 * fallback for a browser that ignores `frame-ancestors`.
 */
export function sendPage(res: ServerResponse, render: (nonce: string) => string) {
  const nonce = randomBytes(16).toString('base64');

  enforceNoStore(res);

  res.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'referrer-policy': 'no-referrer',
    'content-security-policy': [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "connect-src 'self'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; '),
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
  });

  res.end(render(nonce));
}

export function header(req: IncomingMessage, name: string): string | undefined {
  const value = req.headers[name];

  return Array.isArray(value) ? value[0] : value;
}

export function str(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/** The decoded path segment, or null for a malformed escape such as a lone `%`. */
export function decodeSegment(segment: string): string | null {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

export async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const type = (req.headers['content-type'] ?? '').split(';')[0]?.trim().toLowerCase();

  if (type !== 'application/json') return {};

  const chunks: Buffer[] = [];
  let size = 0;

  for await (const chunk of req) {
    size += (chunk as Buffer).length;

    if (size > 16_384) return {};

    chunks.push(chunk as Buffer);
  }

  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));

    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
