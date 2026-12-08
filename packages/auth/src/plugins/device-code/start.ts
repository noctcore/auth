/**
 * Starting a device login (RFC 8628 section 3.1/3.2): the CLI names its
 * client, the device and the scopes it wants, and receives the device code
 * to poll with and the user code to show. Nothing is approved here, so the
 * only check is a per-address throttle and the closed lists: a known client,
 * scopes from the allowlist.
 */
import {
  deviceHash,
  formatUserCode,
  grantToken,
  newDeviceCode,
  newUserCode,
  USER_CODE_PURPOSE,
} from './codes';
import { sha256Hex } from '../../crypto/hash';
import { limit, refused, type Runtime } from './runtime';
import type { PendingLogin } from '../../ports/device-logins';
import { encodeHexLowerCase } from '@oslojs/encoding';
import { randomBytes } from '../../crypto/random';
import { describeError } from '../../shared/describe-error';
import { ok, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { LONE_SURROGATE, storableText, truncateText } from '../../shared/text';

export interface StartDeviceLoginInput {
  /** A client id from your `clients`. */
  readonly clientId: string;
  /** The name the device gives itself (a hostname), 1 to 64 characters: shown on the approval screen. */
  readonly deviceName: string;
  /** Scopes from the allowlist. Fixed here: the approval grants exactly these. */
  readonly scopes?: readonly string[];
  readonly meta: RequestMeta;
}

/** The start answer, for the CLI (RFC 8628 section 3.2). */
export interface DeviceAuthorization {
  /** The CLI's secret: poll with it, never show or log it. */
  readonly deviceCode: string;
  /** What the user types on `verificationUri`, as `XXX-XXX-XXX`. */
  readonly userCode: string;
  readonly verificationUri: string;
  /** Seconds until both codes stop working. */
  readonly expiresIn: number;
  /** Seconds the CLI must wait between polls. */
  readonly interval: number;
}

const MAX_NAME_LENGTH = 64;
const MAX_LOCATION_LENGTH = 100;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/u;

/** Draws another user code when one is claimed or taken by a live login; three collisions in a row is a broken store. */
const OPEN_TRIES = 3;

export async function startDeviceLogin(
  r: Runtime,
  input: StartDeviceLoginInput,
): Promise<AuthResult<DeviceAuthorization>> {
  const { meta } = input;
  const clientId: unknown = input.clientId;

  // Counted first, for any client id: a flood of junk starts is throttled
  // like real ones and cannot fill the audit log with refusal rows.
  const limited = await limit(
    r,
    'start-ip',
    r.core.throttle.ipKey(meta.ip),
    r.settings.startsPerIp,
    meta,
  );

  if (limited) return limited;

  if (typeof clientId !== 'string' || !r.settings.clients.has(clientId))
    return refused(r, 'forbidden', 'unknown_client', null, meta);

  const deviceName: unknown = input.deviceName;

  if (
    typeof deviceName !== 'string' ||
    deviceName.trim() === '' ||
    deviceName.length > MAX_NAME_LENGTH ||
    CONTROL.test(deviceName) ||
    LONE_SURROGATE.test(deviceName)
  )
    return refused(r, 'forbidden', 'invalid_device_name', null, meta);

  const asked: unknown = input.scopes ?? [];

  if (!Array.isArray(asked) || !asked.every((scope) => typeof scope === 'string'))
    return refused(r, 'forbidden', 'invalid_scopes', null, meta);

  const scopes = [...new Set(asked)];

  if (!scopes.every((scope) => r.settings.scopes.has(scope)))
    return refused(r, 'forbidden', 'unknown_scope', null, meta);

  const now = r.core.clock.now();
  const deviceCode = newDeviceCode(r.core.random);

  const login: PendingLogin = {
    id: encodeHexLowerCase(randomBytes(16, r.core.random)),
    clientId,
    scopes,
    deviceName: deviceName.trim(),
    ip: meta.ip,
    // Kept for the approval screen: a lone surrogate or a NUL (which the
    // token row's JSON data cannot hold) reads as U+FFFD.
    userAgent: truncateText(
      storableText(typeof meta.userAgent === 'string' ? meta.userAgent : ''),
      256,
    ),
    location: await locate(r, meta.ip),
    createdAt: now,
    expiresAt: now + r.settings.ttlMs,
    intervalMs: r.settings.intervalMs,
    grantHash: sha256Hex(grantToken(clientId, deviceCode)),
  };

  for (let attempt = 0; attempt < OPEN_TRIES; attempt++) {
    const userCode = newUserCode(r.core.random);
    const stored = r.core.keyedHash(USER_CODE_PURPOSE, userCode);

    // The token store has no insert-if-absent, and two starts that drew one
    // code could both find it free and then overwrite each other. The
    // counter is atomic: of the starts that drew it within a login's
    // lifetime, only the first gets to open it.
    const claim = await r.core.throttle.hit(`device-user-code:${stored}`, {
      limit: 1,
      window: `${r.settings.ttlMs}ms`,
    });

    if (!claim.allowed) continue;

    if (await r.logins.open(login, deviceHash(clientId, deviceCode), stored)) {
      await r.core.emit(
        {
          type: 'device_code.started',
          data: { login: login.id, client: clientId, scopes: scopes.join(' ') },
        },
        meta,
      );

      return ok({
        deviceCode,
        userCode: formatUserCode(userCode),
        verificationUri: r.settings.verificationUri,
        expiresIn: Math.floor(r.settings.ttlMs / 1000),
        interval: r.settings.intervalMs / 1000,
      });
    }
  }

  throw new Error('deviceCode: three user codes in a row were taken; check the token store');
}

/** The app's rough location for an address; none when it throws or answers junk. */
async function locate(r: Runtime, ip: string): Promise<string | null> {
  const { locate } = r.settings;

  if (!locate) return null;

  try {
    const found = await locate(ip);

    return typeof found === 'string' &&
      found.trim() !== '' &&
      found.length <= MAX_LOCATION_LENGTH &&
      !CONTROL.test(found) &&
      !LONE_SURROGATE.test(found)
      ? found.trim()
      : null;
  } catch (error) {
    r.core.logger.error('deviceCode: locate failed', { error: describeError(error) });

    return null;
  }
}
