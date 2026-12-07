import { createVerify } from 'node:crypto';
import { toPublicError, type AuthFailure, type RequestMeta, type StoredSession } from '@noctcore/auth';
import type { CreateApiKeyInput, HeaderSource, VerifiedApiKey } from '@noctcore/auth/api-keys';
import type { AppAuth } from './auth';

type Session = StoredSession<Record<string, never>>;

interface Reply {
  readonly status: number;
  readonly body: unknown;
  readonly headers?: Readonly<Record<string, string>>;
}

/** The status each refusal is sent with; anything else is a 400. */
const STATUS: Record<string, number> = {
  session_expired: 401,
  invalid_token: 401,
  fresh_auth_required: 403,
  second_factor_required: 403,
  invalid_second_factor: 403,
  two_factor_enrollment_required: 403,
  forbidden: 403,
  rate_limited: 429,
};

function refusal(result: AuthFailure): Reply {
  const error = toPublicError(result);

  return {
    status: STATUS[error.code] ?? 400,
    body: { error },
    headers: {
      // A key route answers like any bearer-token API.
      ...(error.code === 'invalid_token' ? { 'www-authenticate': 'Bearer' } : {}),
      ...(error.retryAfterSeconds ? { 'retry-after': String(error.retryAfterSeconds) } : {}),
    },
  };
}

/** POST /settings/api-keys { name, scopes, expiresIn, code? }, from the signed-in settings page. */
export async function createKey(
  auth: AppAuth,
  session: Session,
  body: { name: string; scopes: string[]; expiresIn: string; code?: string },
  meta: RequestMeta,
): Promise<Reply> {
  const result = await auth.apiKeys.create({
    session,
    name: body.name,
    scopes: body.scopes,
    // Checked by the plugin: a duration up to maxTtl, or 'never' only when allowed.
    expiresIn: body.expiresIn as CreateApiKeyInput<Record<string, never>>['expiresIn'],
    // A code from the authenticator, unless the session made a step-up already.
    ...(body.code ? { secondFactor: body.code } : {}),
    meta,
  });

  if (!result.ok) return refusal(result);

  // The only time the secret leaves the server: show it once, never store it.
  return { status: 201, body: { key: result.value.key, token: result.value.token } };
}

/** GET /settings/api-keys */
export async function listKeys(auth: AppAuth, session: Session, meta: RequestMeta): Promise<Reply> {
  const result = await auth.apiKeys.list({ session, meta });

  return result.ok ? { status: 200, body: { keys: result.value } } : refusal(result);
}

/** DELETE /settings/api-keys/:id */
export async function revokeKey(
  auth: AppAuth,
  session: Session,
  id: string,
  meta: RequestMeta,
): Promise<Reply> {
  const result = await auth.apiKeys.revoke({ session, id, meta });

  return result.ok ? { status: 204, body: null } : refusal(result);
}

/**
 * The guard in front of every route a key may call: the key from the
 * Authorization header, then the scope this route needs, for its owner now.
 * Pass the full URL, so a key in the query string is refused.
 */
export async function withKey(
  auth: AppAuth,
  request: { headers: HeaderSource; url: string; meta: RequestMeta },
  scope: string,
): Promise<{ key: VerifiedApiKey } | { reply: Reply }> {
  const verified = await auth.apiKeys.verify(request);

  if (!verified.ok) return { reply: refusal(verified) };

  const allowed = await auth.apiKeys.requireScope(verified.value, scope, request.meta);

  return allowed.ok ? { key: verified.value } : { reply: refusal(allowed) };
}

/** GitHub's public keys for secret scanning alerts. */
const GITHUB_KEYS = 'https://api.github.com/meta/public_keys/secret_scanning';

/**
 * POST /hooks/secret-scanning, the alert endpoint registered with GitHub's
 * secret scanning partner program. The body must be the raw bytes GitHub
 * sent: the signature covers them exactly.
 */
export async function secretScanningAlert(
  auth: AppAuth,
  rawBody: string,
  headers: { keyId: string | undefined; signature: string | undefined },
): Promise<Reply> {
  const keys = (await (await fetch(GITHUB_KEYS)).json()) as {
    public_keys?: { key_identifier: string; key: string }[];
  };
  const publicKey = keys.public_keys?.find((k) => k.key_identifier === headers.keyId)?.key;
  const genuine =
    publicKey !== undefined &&
    headers.signature !== undefined &&
    createVerify('SHA256').update(rawBody).verify(publicKey, headers.signature, 'base64');

  if (!genuine) return { status: 401, body: null };

  const reports = JSON.parse(rawBody) as { token?: unknown }[];

  // Revokes a reported key only when the whole key matches: a made-up secret
  // beside a real (public) key id revokes nothing.
  for (const report of Array.isArray(reports) ? reports : [])
    if (typeof report.token === 'string') await auth.apiKeys.revokeLeaked({ token: report.token });

  return { status: 200, body: null };
}
