/**
 * The browser side of a device login: a signed-in user types the user code,
 * sees what is asking (`lookup`), and approves or denies it.
 *
 * Every step needs a live session read from the store, and every one counts
 * against `approvalsPerUser` and `approvalsPerIp` BEFORE the code is looked
 * up, right or wrong, so the short code cannot be guessed in bulk. A wrong
 * code, an expired one and one already decided answer the same
 * (`invalid_token`).
 *
 * Approving needs more, in this order: the user's explicit statement that
 * they started this login on their own device (`startedOnMyDevice: true`;
 * a code someone sent them is the attack), fresh authentication, and the
 * second factor through the `beforeSensitiveAction` hooks (action
 * `device_code_approve`), with no second factor owed. With the api-key
 * credential these checks are the ones `apiKeys.authorizeCreation` runs
 * (action `api_key_create`), which also checks the scopes against the owner
 * and hands back a grant for the poll. Only then is the code consumed, and
 * only the call that consumes it writes a decision: an approve and a deny
 * racing decide once.
 *
 * The approving browser gets a confirmation, never the credential: the
 * credential is minted when the CLI polls.
 */
import { normalizeUserCode, USER_CODE_PURPOSE } from './codes';
import {
  limit,
  liveSession,
  loginView,
  refused,
  type DeviceLoginView,
  type Runtime,
} from './runtime';
import type { PendingLogin } from '../../ports/device-logins';
import { firstRefusal } from '../../core/hooks';
import type { StoredSession } from '../../ports/stores';
import { fail, ok, type AuthFailure, type AuthResult } from '../../shared/errors';
import { tryFrozenView } from '../../shared/frozen';
import type { RequestMeta } from '../../shared/meta';

/** The action name the `beforeSensitiveAction` hooks and the audit rows see. */
export const APPROVE_ACTION = 'device_code_approve';

export interface DeviceCodeInput<A> {
  /** The signed-in user's session, as `validateRequest` returned it: read again from the store. */
  readonly session: StoredSession<A>;
  /** The code as the user typed it: case, spaces and dashes do not matter. */
  readonly userCode: string;
  readonly meta: RequestMeta;
}

export interface ApproveDeviceLoginInput<A> extends DeviceCodeInput<A> {
  /**
   * The user's explicit answer to "I started this login on my own device,
   * just now": only a literal `true` approves. Ask it as its own control on
   * the approval screen, never checked by default.
   */
  readonly startedOnMyDevice: true;
  /** A second-factor code with the request, for a user with a factor and no step-up in this session. */
  readonly secondFactor?: string;
}

/** Never a credential: the CLI receives that when it polls. */
export interface DeviceDecision {
  readonly login: DeviceLoginView;
}

/** A code that never matches: what an unreadable entry is looked up as, so it costs the same. */
/** The session as the hooks take it. */
type HookSession = Parameters<Runtime['core']['hooks']['sessionStanding'][number]>[0]['session'];

/** The throttle scope of the site-wide wrong-code window: one for every user and address. */
const SITE_WINDOW = 'device-wrong-codes:site';

const NO_CODE = '\u0000not-a-user-code';

const invalid = (r: Runtime, userId: string, meta: RequestMeta) =>
  refused(r, 'invalid_token', 'user_code_invalid', userId, meta);

interface Found<A> {
  readonly live: StoredSession<A>;
  readonly login: PendingLogin;
  readonly userCode: string;
  readonly device: string;
}

/** The live session, the throttles, then the code: what every browser step starts with. */
async function find<A>(r: Runtime, input: DeviceCodeInput<A>): Promise<AuthResult<Found<A>>> {
  const { meta } = input;
  const live = await liveSession(r, input.session);

  if (!live) return refused(r, 'session_expired', 'session_not_active', null, meta);

  // Counted before the code is compared, right or wrong.
  const limited =
    (await limit(r, 'approve-user', live.userId, r.settings.approvalsPerUser, meta)) ??
    (await limit(r, 'approve-ip', meta.ip, r.settings.approvalsPerIp, meta));

  if (limited) return limited;

  // Site-wide, wrong codes only: a full window refuses everyone until it resets.
  const site = await r.core.throttle.peek(SITE_WINDOW, r.settings.wrongCodesSiteWide);

  if (!site.allowed)
    return fail('rate_limited', 'rate_limited:device-wrong-codes', {
      retryAfterSeconds: site.retryAfterSeconds,
    });

  const code = normalizeUserCode(input.userCode);
  const found = await r.logins.byUserCode(r.core.keyedHashes(USER_CODE_PURPOSE, code ?? NO_CODE));

  if (!code || !found) {
    const wrong = await r.core.throttle.hit(SITE_WINDOW, r.settings.wrongCodesSiteWide);

    // The wrong code that fills the window writes the one alert row.
    if (wrong.count === r.settings.wrongCodesSiteWide.limit)
      await r.core.emit({ type: 'rate_limit.exceeded', reason: 'device-wrong-codes' }, meta);

    return invalid(r, live.userId, meta);
  }

  return ok({ live, ...found });
}

/** What the code is asking for, for the approval screen. Decides nothing. */
export async function lookupDeviceLogin<A>(
  r: Runtime,
  input: DeviceCodeInput<A>,
): Promise<AuthResult<DeviceLoginView>> {
  const found = await find(r, input);

  return found.ok ? ok(loginView(r, found.value.login, input.meta)) : found;
}

export async function approveDeviceLogin<A>(
  r: Runtime,
  input: ApproveDeviceLoginInput<A>,
): Promise<AuthResult<DeviceDecision>> {
  const { meta } = input;

  // The scopes were fixed at start; an approval that names any is refused,
  // so a caller can never believe it narrowed or widened them.
  if ('scopes' in input)
    return refused(r, 'forbidden', 'scopes_fixed_at_start', input.session?.userId ?? null, meta);

  if ((input.startedOnMyDevice as unknown) !== true)
    return refused(r, 'forbidden', 'confirmation_missing', input.session?.userId ?? null, meta);

  const found = await find(r, input);

  if (!found.ok) return found;

  const { live, login, userCode, device } = found.value;

  const checked = r.grants
    ? await grantFor(r, live, login, input)
    : await checkApprover(r, live, input);

  if (!checked.ok) return checked;

  const decided = await r.logins.decide(login, userCode, device, {
    kind: 'approved',
    userId: live.userId,
    sessionId: live.id,
    keyId: checked.value,
  });

  // Another decision, or the expiry, got there first. A grant made above is
  // left to expire unredeemed: only this login's device code can redeem it.
  if (!decided) return invalid(r, live.userId, meta);

  const view = loginView(r, login, meta);

  await r.core.emit(
    {
      type: 'device_code.approved',
      userId: live.userId,
      data: {
        login: login.id,
        client: login.clientId,
        scopes: login.scopes.join(' '),
        sameAddress: view.sameAddress,
      },
    },
    meta,
  );

  return ok({ login: view });
}

export async function denyDeviceLogin<A>(
  r: Runtime,
  input: DeviceCodeInput<A>,
): Promise<AuthResult<DeviceDecision>> {
  const found = await find(r, input);

  if (!found.ok) return found;

  const { live, login, userCode, device } = found.value;

  const decided = await r.logins.decide(login, userCode, device, {
    kind: 'denied',
    userId: live.userId,
  });

  if (!decided) return invalid(r, live.userId, input.meta);

  await r.core.emit(
    {
      type: 'device_code.denied',
      userId: live.userId,
      data: { login: login.id, client: login.clientId },
    },
    input.meta,
  );

  return ok({ login: loginView(r, login, input.meta) });
}

/**
 * The api-key credential: every check of `authorizeCreation`, answered with
 * the key id of a grant issued to the login's grant hash (redeemable only
 * with the device code).
 */
async function grantFor<A>(
  r: Runtime,
  live: StoredSession<A>,
  login: PendingLogin,
  input: ApproveDeviceLoginInput<A>,
): Promise<AuthResult<string>> {
  const credential = r.settings.credential;
  const grants = r.grants;

  if (!grants || credential.kind !== 'api-key') return fail('forbidden', 'no_api_keys');

  const client = r.settings.clients.get(login.clientId) ?? login.clientId;

  const grant = await grants.authorizeCreation(
    {
      session: live,
      name: `${client} on ${login.deviceName}`.slice(0, 100),
      scopes: login.scopes,
      expiresIn: credential.expiresIn,
      ...(input.secondFactor === undefined ? {} : { secondFactor: input.secondFactor }),
      meta: input.meta,
    },
    login.grantHash,
  );

  return grant.ok ? ok(grant.value.grant) : grant;
}

/** The session credential: fresh authentication, the second factor, no factor owed. */
async function checkApprover<A>(
  r: Runtime,
  live: StoredSession<A>,
  input: ApproveDeviceLoginInput<A>,
): Promise<AuthResult<null>> {
  const { meta } = input;
  const fresh = r.core.requireFreshAuth(live);

  if (!fresh.ok) return refused(r, fresh.code, fresh.reason, live.userId, meta);

  const owner = await r.core.users.findById(live.userId);

  if (!owner) return refused(r, 'session_expired', 'owner_missing', live.userId, meta);

  // Frozen views, id and email pinned: no hook can point a later one at
  // another account or session.
  const user = r.core.readOnlyUser(owner, 'device-code-approve');

  if (!user.ok) return refused(r, user.code, user.reason, live.userId, meta);

  const session = tryFrozenView(live as HookSession);

  if (!session.ok) return refused(r, 'forbidden', `session_${session.reason}`, live.userId, meta);

  const refusal = await firstRefusal(r.core.hooks.beforeSensitiveAction, {
    user: user.value,
    session: session.value,
    action: APPROVE_ACTION,
    secondFactor: input.secondFactor,
    meta,
  });

  if (refusal) return refused(r, refusal.code, refusal.reason, live.userId, meta);

  const owed = await factorOwed(r, session.value, meta);

  return owed ? owed : ok(null);
}

/**
 * A refusal when a `sessionStanding` hook says the user owes a second factor
 * (grace or enrollment-only): a login approved now would outlive the
 * enforcement.
 */
async function factorOwed(
  r: Runtime,
  session: HookSession,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  for (const hook of r.core.hooks.sessionStanding) {
    const state = (await hook({ session, meta }))?.twoFactor?.state;

    if (state === 'grace' || state === 'enrollment-only')
      return refused(
        r,
        'two_factor_enrollment_required',
        state === 'grace' ? 'enrollment_pending' : 'enrollment_only',
        session.userId,
        meta,
      );
  }

  return null;
}
