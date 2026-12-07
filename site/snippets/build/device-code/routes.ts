import { toPublicError, type AuthFailure, type RequestMeta, type StoredSession } from '@noctcore/auth';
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
    headers: error.retryAfterSeconds ? { 'retry-after': String(error.retryAfterSeconds) } : {},
  };
}

const text = (value: unknown) => (typeof value === 'string' ? value : '');

// The CLI's two routes ------------------------------------------------------
// No cookie is read and no session exists, so no CSRF check applies: exempt
// exactly these two paths (in NestJS `csrf.exempt` and @Public(), in tRPC a
// bare procedure). They are throttled and bound to the client id instead.

/** POST /api/device/code { client_id, device_name, scope? }, called by the CLI. */
export async function startLogin(
  auth: AppAuth,
  body: Record<string, unknown>,
  meta: RequestMeta,
): Promise<Reply> {
  const result = await auth.deviceCode.start({
    clientId: text(body.client_id),
    deviceName: text(body.device_name),
    scopes: text(body.scope).split(' ').filter(Boolean),
    meta,
  });

  if (!result.ok) return refusal(result);

  // RFC 8628 names. No verification_uri_complete: the code is never put in a link.
  return {
    status: 200,
    body: {
      device_code: result.value.deviceCode,
      user_code: result.value.userCode,
      verification_uri: result.value.verificationUri,
      expires_in: result.value.expiresIn,
      interval: result.value.interval,
    },
    headers: { 'cache-control': 'no-store' },
  };
}

/** POST /api/device/token { grant_type, client_id, device_code }, polled by the CLI. */
export async function pollLogin(
  auth: AppAuth,
  body: Record<string, unknown>,
  meta: RequestMeta,
): Promise<Reply> {
  const result = await auth.deviceCode.poll({
    clientId: text(body.client_id),
    deviceCode: text(body.device_code),
    meta,
  });

  // authorization_pending, slow_down, access_denied or expired_token, as RFC 8628
  // names them. `interval` is the one to keep from now. `result.reason` stays on the server.
  if (!result.ok)
    return {
      status: 400,
      body: { error: result.error, ...(result.interval === undefined ? {} : { interval: result.interval }) },
      headers: { 'cache-control': 'no-store' },
    };

  const credential = result.value;

  // This app hands out API keys only (see credential in auth.ts).
  if (credential.kind !== 'api-key') return { status: 500, body: { error: 'server_error' } };

  return {
    status: 200,
    body: {
      access_token: credential.token,
      token_type: 'Bearer',
      scope: credential.key.scopes.join(' '),
    },
    headers: { 'cache-control': 'no-store' },
  };
}

// The browser's three routes ------------------------------------------------
// The user is signed in, so these sit behind the CSRF check like any other
// state-changing route, and the answer carries no credential.

/** POST /api/device/lookup { user_code }: what the code asks for, for the approval screen. */
export async function lookupLogin(
  auth: AppAuth,
  session: Session,
  body: Record<string, unknown>,
  meta: RequestMeta,
): Promise<Reply> {
  const result = await auth.deviceCode.lookup({ session, userCode: text(body.user_code), meta });

  // client, deviceName, scopes, startedFrom { ip, userAgent, location }, sameAddress, createdAt, expiresAt
  return result.ok ? { status: 200, body: { login: result.value } } : refusal(result);
}

/** POST /api/device/approve { user_code, started_on_my_device, second_factor? } */
export async function approveLogin(
  auth: AppAuth,
  session: Session,
  body: Record<string, unknown>,
  meta: RequestMeta,
): Promise<Reply> {
  // The screen asks this as its own, unchecked box. Only a literal true goes on.
  if (body.started_on_my_device !== true)
    return { status: 400, body: { error: { code: 'confirmation_required' } } };

  const secondFactor = text(body.second_factor);

  const result = await auth.deviceCode.approve({
    session,
    userCode: text(body.user_code),
    startedOnMyDevice: true,
    // A code from the authenticator, unless this session made a step-up already.
    ...(secondFactor ? { secondFactor } : {}),
    meta,
  });

  // A confirmation only. The key goes to the CLI's next poll, never to this browser.
  return result.ok ? { status: 200, body: { approved: true } } : refusal(result);
}

/** POST /api/device/deny { user_code } */
export async function denyLogin(
  auth: AppAuth,
  session: Session,
  body: Record<string, unknown>,
  meta: RequestMeta,
): Promise<Reply> {
  const result = await auth.deviceCode.deny({ session, userCode: text(body.user_code), meta });

  return result.ok ? { status: 200, body: { denied: true } } : refusal(result);
}
