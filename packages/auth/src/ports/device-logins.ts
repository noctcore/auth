/**
 * A device login's state, kept in the token store as three rows of one
 * login, each under the login's own owner key (`device-flow:<id>`, never a
 * user id), so the store's one-token-per-owner rule never lets two logins
 * replace each other:
 *
 * - `device-code`, found by the device code's hash: what was asked for, and
 *   its `attempts` count the `slow_down` answers (an atomic, capped increment);
 * - `device-user-code`, found by the user code's HMAC: the same, for the
 *   approval screen. Consuming it is the decision: of an approve and a deny
 *   racing, exactly one consumes it, and only that one writes the decision,
 *   so a decision is made once and never changed;
 * - `device-decision`, found by the device code's hash: approved (with what
 *   the poll needs to mint the credential) or denied. Consuming it is the
 *   poll that receives the credential: of concurrent polls exactly one does.
 *
 * No row holds a secret: the device code is kept as a hash, the user code as
 * an HMAC, and an API key grant is pinned to the hash of a token derived from
 * the device code, so only the CLI holding the code can redeem it.
 *
 * Every row expires with the login. Nothing here checks a user, a session
 * or a throttle: the flows do, before they call in.
 *
 * `deviceCodeStoreConformance` in `@noctcore/auth/testing` runs these steps
 * against a token store, under concurrency. The device-code plugin
 * (`plugins/device-code`) is the only caller.
 */
import { TOKEN_PURPOSE } from '../crypto/purposes';
import type { Clock } from './clock';
import type { StoredToken, TokenStore } from './stores';

export const DEVICE_PURPOSE = TOKEN_PURPOSE.deviceCode;
export const USER_CODE_ROW_PURPOSE = TOKEN_PURPOSE.deviceUserCode;
export const DECISION_PURPOSE = TOKEN_PURPOSE.deviceDecision;

/** What a login asked for, as shown on the approval screen and checked at the poll. */
export interface PendingLogin {
  /** The login's own id: random, public in audit rows, never a credential. */
  readonly id: string;
  readonly clientId: string;
  readonly scopes: readonly string[];
  /** The name the device gave itself: claimed, not proved. */
  readonly deviceName: string;
  readonly ip: string;
  readonly userAgent: string;
  readonly location: string | null;
  /** ms since the epoch. */
  readonly createdAt: number;
  /** ms since the epoch. */
  readonly expiresAt: number;
  readonly intervalMs: number;
  /**
   * The SHA-256 of the login's grant token, which is derived from the device
   * code: an API key grant is issued to this hash, so redeeming it needs the
   * device code.
   */
  readonly grantHash: string;
}

export type Decision =
  | {
      readonly kind: 'approved';
      readonly userId: string;
      /** The approving session's store key: it must still be live when the credential is minted. */
      readonly sessionId: string;
      /**
       * The key id an API key creation grant pins, for the api-key
       * credential. Not redeemable alone: the grant's token is derived from
       * the device code.
       */
      readonly keyId: string | null;
    }
  | { readonly kind: 'denied'; readonly userId: string };

/** The store key the rows of one login share. */
export const ownerOf = (loginId: string): string => `device-flow:${loginId}`;

function encode(login: PendingLogin): Record<string, string> {
  return {
    login: login.id,
    client: login.clientId,
    scopes: login.scopes.join(' '),
    name: login.deviceName,
    ip: login.ip,
    ua: login.userAgent,
    ...(login.location === null ? {} : { location: login.location }),
    created: String(login.createdAt),
    interval: String(login.intervalMs),
    grant: login.grantHash,
  };
}

function decode(row: StoredToken): PendingLogin | null {
  const { data } = row;
  const createdAt = Number(data['created']);
  const intervalMs = Number(data['interval']);

  if (!data['login'] || !data['client'] || !Number.isFinite(createdAt) || !(intervalMs > 0))
    return null;

  return {
    id: data['login'],
    clientId: data['client'],
    scopes: data['scopes'] ? data['scopes'].split(' ') : [],
    deviceName: data['name'] ?? '',
    ip: data['ip'] ?? '',
    userAgent: data['ua'] ?? '',
    location: data['location'] ?? null,
    createdAt,
    expiresAt: row.expiresAt,
    intervalMs,
    grantHash: data['grant'] ?? '',
  };
}

export class DeviceLogins {
  constructor(
    private readonly store: TokenStore,
    private readonly clock: Clock,
  ) {}

  private live(row: StoredToken | null): row is StoredToken {
    return row !== null && row.expiresAt > this.clock.now();
  }

  /**
   * Stores a new login under its device code's hash and its user code's
   * HMAC. False, with nothing stored, when a live login already holds that
   * user code (draw another and try again). The check and the writes are
   * not one atomic step, so the caller claims the code on an atomic counter
   * first (the device-code plugin's start does).
   */
  async open(login: PendingLogin, device: string, userCode: string): Promise<boolean> {
    const held = await this.store.find(USER_CODE_ROW_PURPOSE, userCode);

    if (this.live(held)) return false;

    // An expired login the store has not purged yet still holds the row:
    // remove it, so the put below is no second row for one hash.
    if (held) await this.store.consume(USER_CODE_ROW_PURPOSE, userCode);

    const base = { userId: ownerOf(login.id), expiresAt: login.expiresAt, attempts: 0 };

    await this.store.put({
      ...base,
      purpose: DEVICE_PURPOSE,
      hash: device,
      data: { ...encode(login), code: userCode },
    });

    await this.store.put({
      ...base,
      purpose: USER_CODE_ROW_PURPOSE,
      hash: userCode,
      data: { ...encode(login), device },
    });

    return true;
  }

  /** The live login polled with this device code, its `slow_down` count and its user code's HMAC. */
  async byDevice(device: string): Promise<{
    readonly login: PendingLogin;
    readonly slowDowns: number;
    readonly userCode: string;
  } | null> {
    const row = await this.store.find(DEVICE_PURPOSE, device);
    const login = this.live(row) ? decode(row) : null;

    return login && row
      ? { login, slowDowns: row.attempts, userCode: row.data['code'] ?? '' }
      : null;
  }

  /**
   * The live, undecided login with this user code, tried under each HMAC
   * given (the current key first, then a rotation's previous keys). Every
   * hash is looked up, found or not, so the work does not say which matched.
   */
  async byUserCode(hashes: readonly string[]): Promise<{
    readonly login: PendingLogin;
    readonly userCode: string;
    readonly device: string;
  } | null> {
    const rows = await Promise.all(
      hashes.map((hash) => this.store.find(USER_CODE_ROW_PURPOSE, hash)),
    );

    const row = rows.find((found) => this.live(found)) ?? null;
    const login = row ? decode(row) : null;
    const device = row?.data['device'];

    return login && row && device ? { login, userCode: row.hash, device } : null;
  }

  /**
   * Counts one `slow_down` on the login, atomically: the new count, or null
   * when it already holds `max` (or is gone).
   */
  async slowDown(device: string, max: number): Promise<number | null> {
    if (!this.store.incrementAttemptsByHash)
      throw new Error('deviceCode: the token store needs incrementAttemptsByHash');

    return this.store.incrementAttemptsByHash(DEVICE_PURPOSE, device, max);
  }

  /**
   * Decides the login once: consumes its user code and, only if this call
   * took it while live, writes the decision. False when another decision (or
   * the expiry) got there first; nothing is written then.
   */
  async decide(
    login: PendingLogin,
    userCode: string,
    device: string,
    decision: Decision,
  ): Promise<boolean> {
    const taken = await this.store.consume(USER_CODE_ROW_PURPOSE, userCode);

    if (!this.live(taken)) return false;

    const data: Record<string, string> =
      decision.kind === 'approved'
        ? {
            decision: 'approved',
            user: decision.userId,
            session: decision.sessionId,
            ...(decision.keyId === null ? {} : { key: decision.keyId }),
          }
        : { decision: 'denied', user: decision.userId };

    await this.store.put({
      purpose: DECISION_PURPOSE,
      userId: ownerOf(login.id),
      hash: device,
      expiresAt: taken.expiresAt,
      attempts: 0,
      data,
    });

    return true;
  }

  /** Whether the login is decided, without taking the decision. */
  async decided(device: string): Promise<boolean> {
    return this.live(await this.store.find(DECISION_PURPOSE, device));
  }

  /**
   * Takes the decision, once: of concurrent polls exactly one gets it. The
   * device code goes with it, so every later poll finds no login.
   */
  async take(device: string): Promise<Decision | null> {
    const row = await this.store.consume(DECISION_PURPOSE, device);

    await this.store.consume(DEVICE_PURPOSE, device);

    if (!this.live(row)) return null;

    const { data } = row;
    const userId = data['user'];

    if (!userId) return null;

    if (data['decision'] === 'denied') return { kind: 'denied', userId };

    if (data['decision'] !== 'approved' || !data['session']) return null;

    return { kind: 'approved', userId, sessionId: data['session'], keyId: data['key'] ?? null };
  }

  /** Ends a login whatever its state: every row of it is removed. */
  async close(device: string, userCode: string): Promise<void> {
    await this.store.consume(USER_CODE_ROW_PURPOSE, userCode);
    await this.store.consume(DEVICE_PURPOSE, device);
    await this.store.consume(DECISION_PURPOSE, device);
  }
}
