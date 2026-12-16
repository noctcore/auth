/**
 * The CLI's poll (RFC 8628 section 3.4/3.5), with its device code and the
 * client id that started the login.
 *
 * - An unknown, expired or spent code, or one polled by another client,
 *   answers `expired_token`: the code is stored bound to its client, so a
 *   wrong client simply finds nothing.
 * - The server keeps the interval: one poll per interval passes. A poll
 *   inside it answers `slow_down` and adds 5 seconds to the interval for the
 *   rest of the code's life; after `MAX_SLOW_DOWNS` of those, the next poll
 *   too early ends the login (`access_denied`), so a client that ignores the
 *   interval gets nothing for the rest of the code's life.
 * - Undecided: `authorization_pending`. Denied: `access_denied`.
 * - Approved: the decision is taken atomically, so exactly one poll gets it,
 *   and the device code goes with it. Then the credential is minted, and only
 *   if the approving session is still live: a session (issued `via:
 *   'device-code'` as a re-issue of that session, so its epoch fences it and
 *   the second-factor enforcement sees it) or an API key from the approval's
 *   grant (`createFromGrant`, which checks the session, the owner, the scopes
 *   and the cap again). A refused mint answers `access_denied`.
 */
import { deviceHash, grantToken, isDeviceCode } from './codes';
import { MAX_SLOW_DOWNS, SLOW_DOWN_STEP_MS } from './options';
import type { KeyCredential, Runtime } from './runtime';
import { DISABLED_REASON } from '../../core/hooks';
import type { Decision, PendingLogin } from '../../ports/device-logins';
import type { AuthFailure } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import type { DevicePollError } from '../../shared/result-codes';
import type { ApiKeyView } from '../api-keys/runtime';

export interface PollDeviceLoginInput {
  readonly clientId: string;
  readonly deviceCode: string;
  readonly meta: RequestMeta;
}

/** The credential a CLI receives, once. Hand it to the CLI only, never log it. */
export type DeviceLoginCredential =
  | {
      readonly kind: 'session';
      /** The session token: the CLI sends it as the app expects (a cookie, or a header your app reads). */
      readonly token: string;
      readonly userId: string;
      /** ms since the epoch. */
      readonly expiresAt: number;
    }
  | {
      readonly kind: 'api-key';
      /** The whole key, `<prefix>_<id>_<secret>`. */
      readonly token: string;
      readonly key: ApiKeyView;
    };

/** The RFC 8628 error codes a poll answers, catalogued in shared/result-codes.ts. */
export type { DevicePollError } from '../../shared/result-codes';

export type DevicePollResult =
  | { readonly ok: true; readonly value: DeviceLoginCredential }
  | {
      readonly ok: false;
      /** Send it as the `error` of the token response. */
      readonly error: DevicePollError;
      /** The interval the CLI must keep from now, in seconds: with `slow_down` and `authorization_pending`. */
      readonly interval?: number;
      /** Internal cause for audit and metrics. Never send it to the client. */
      readonly reason: string;
    };

/**
 * Why no credential was minted: the failure that stopped it, or a reason of
 * the poll's own, written into the audit row as an `AuthFailure` reason is.
 */
type NotMinted = Pick<AuthFailure, 'reason'>;

const answer = (error: DevicePollError, reason: string, intervalMs?: number): DevicePollResult =>
  intervalMs === undefined
    ? { ok: false, error, reason }
    : { ok: false, error, reason, interval: intervalMs / 1000 };

export async function pollDeviceLogin(
  r: Runtime,
  input: PollDeviceLoginInput,
): Promise<DevicePollResult> {
  const { meta } = input;
  const clientId: unknown = input.clientId;
  const deviceCode: unknown = input.deviceCode;

  if (
    typeof clientId !== 'string' ||
    !r.settings.clients.has(clientId) ||
    !isDeviceCode(deviceCode)
  )
    return answer('expired_token', 'device_code_unknown');

  const device = deviceHash(clientId, deviceCode);
  const found = await r.logins.byDevice(device);

  if (!found) return answer('expired_token', 'device_code_unknown');

  const { login, slowDowns, userCode } = found;
  const intervalMs = login.intervalMs + slowDowns * SLOW_DOWN_STEP_MS;

  // One poll per interval: the window is the login's at its current level.
  const pace = await r.core.throttle.hit(`device-poll:${login.id}:${slowDowns}`, {
    limit: 1,
    window: `${intervalMs}ms`,
  });

  if (!pace.allowed) return slowDown(r, login, device, userCode, meta);

  if (!(await r.logins.decided(device)))
    return answer('authorization_pending', 'pending', intervalMs);

  const decision = await r.logins.take(device);

  if (!decision) return answer('expired_token', 'decision_taken');

  if (decision.kind === 'denied') return answer('access_denied', 'denied');

  return mint(r, login, deviceCode, decision, meta);
}

/** A poll inside the interval: `slow_down` with a longer one, or the end of the login. */
async function slowDown(
  r: Runtime,
  login: PendingLogin,
  device: string,
  userCode: string,
  meta: RequestMeta,
): Promise<DevicePollResult> {
  const count = await r.logins.slowDown(device, MAX_SLOW_DOWNS);

  if (count === null) {
    await r.logins.close(device, userCode);

    await r.core.emit(
      {
        type: 'device_code.refused',
        reason: 'polling_too_fast',
        data: { login: login.id, client: login.clientId },
      },
      meta,
    );

    return answer('access_denied', 'polling_too_fast');
  }

  const intervalMs = login.intervalMs + count * SLOW_DOWN_STEP_MS;

  // The new interval starts now: the next poll inside it is too early again.
  await r.core.throttle.hit(`device-poll:${login.id}:${count}`, {
    limit: 1,
    window: `${intervalMs}ms`,
  });

  return answer('slow_down', 'slow_down', intervalMs);
}

async function mint(
  r: Runtime,
  login: PendingLogin,
  deviceCode: string,
  decision: Extract<Decision, { kind: 'approved' }>,
  meta: RequestMeta,
): Promise<DevicePollResult> {
  const credential = r.keys
    ? await apiKey(r.keys, login, deviceCode, decision, meta)
    : await session(r, decision, meta);

  if ('reason' in credential) {
    await r.core.emit(
      {
        type: 'device_code.refused',
        userId: decision.userId,
        reason: credential.reason,
        data: { login: login.id, client: login.clientId },
      },
      meta,
    );

    return answer('access_denied', credential.reason);
  }

  await r.core.emit(
    {
      type: 'device_code.redeemed',
      userId: decision.userId,
      data: { login: login.id, client: login.clientId, credential: credential.kind },
    },
    meta,
  );

  return { ok: true, value: credential };
}

/** The key the approval's grant was issued for, or why it was refused. */
async function apiKey(
  keys: KeyCredential,
  login: PendingLogin,
  deviceCode: string,
  decision: Extract<Decision, { kind: 'approved' }>,
  meta: RequestMeta,
): Promise<DeviceLoginCredential | NotMinted> {
  // An approval in api-key mode always writes the key id, so this is reached
  // only through a damaged or tampered decision row: it mints nothing.
  if (decision.keyId === null) return { reason: 'grant_missing' };

  const created = await keys.grants.createFromGrant({
    grant: `${decision.keyId}.${grantToken(login.clientId, deviceCode)}`,
    meta,
  });

  return created.ok
    ? { kind: 'api-key', token: created.value.token, key: created.value.key }
    : created;
}

/**
 * A session for the approving user, issued as a re-issue of the approving
 * session read live now: ended since the approval (a sign-out, a reset, an
 * email revert, sign out everywhere), it mints nothing.
 */
async function session(
  r: Runtime,
  decision: Extract<Decision, { kind: 'approved' }>,
  meta: RequestMeta,
): Promise<DeviceLoginCredential | NotMinted> {
  const approving = await r.core.sessions.findActive(decision.sessionId);

  if (approving?.userId !== decision.userId) return { reason: 'approving_session_ended' };

  const owner = await r.core.users.findById(decision.userId);

  if (!owner) return { reason: 'owner_missing' };
  if (await r.core.isAccountDisabled(owner.id)) return { reason: DISABLED_REASON };

  const user = r.core.readOnlyUser(owner, 'device-code-poll');

  if (!user.ok) return user;

  const issued = await r.core.issueSession(user.value, {
    via: 'device-code',
    inherit: approving,
    // The CLI never authenticated: it is only as fresh as the approval was,
    // so it cannot approve another login or pass a fresh-auth gate later.
    authenticatedAt: approving.authenticatedAt,
    meta,
  });

  if (!issued.ok) return issued;

  return {
    kind: 'session',
    token: issued.value.token,
    userId: issued.value.session.userId,
    expiresAt: issued.value.session.expiresAt,
  };
}
