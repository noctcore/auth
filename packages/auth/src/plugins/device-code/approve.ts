/**
 * The browser side of a device login: a signed-in user types the user code,
 * sees what is asking (`lookup`), and approves or denies it.
 *
 * Every step needs a live session read from the store, and every one counts
 * against `approvalsPerUser`, `approvalsPerIp` and `approvalsSiteWide`
 * BEFORE the code is looked up, right or wrong, so the short code cannot be
 * guessed in bulk. A wrong code, an expired one and one already decided
 * answer the same (`invalid_token`). A login whose client the app has since
 * removed from `clients` cannot be looked up or approved (`unknown_client`);
 * it can still be denied.
 *
 * Approving reads the session through `requireActingSession`, so a session
 * of an account the app disabled approves nothing; looking a code up and
 * denying a login read only that it is live, on purpose: they grant nothing,
 * so a session of a disabled account its revocation missed can still deny.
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
  type KeyCredential,
  type Runtime,
} from './runtime';
import type { PendingLogin } from '../../ports/device-logins';
import { firstRefusal } from '../../core/hooks';
import type { StoredSession } from '../../ports/stores';
import { ok, type AuthFailure, type AuthResult } from '../../shared/errors';
import { tryFrozenView } from '../../shared/frozen';
import type { RequestMeta } from '../../shared/meta';
import { truncateText } from '../../shared/text';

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

/** The session as the hooks take it. */
type HookSession = Parameters<Runtime['core']['hooks']['sessionStanding'][number]>[0]['session'];

/** A code that never matches: what an unreadable entry is looked up as, so it costs the same. */
const NO_CODE = '\u0000not-a-user-code';

const invalid = (r: Runtime, userId: string, meta: RequestMeta) =>
  refused(r, 'invalid_token', 'user_code_invalid', userId, meta);

interface Found<A> {
  readonly live: StoredSession<A>;
  readonly login: PendingLogin;
  readonly userCode: string;
  readonly device: string;
}

/**
 * The live session, the throttles, then the code: what every browser step
 * starts with. `acting` (an approval) also refuses a session of a disabled
 * account, before any count.
 */
async function find<A>(
  r: Runtime,
  input: DeviceCodeInput<A>,
  acting = false,
): Promise<AuthResult<Found<A>>> {
  const { meta } = input;
  const session = await sessionOf(r, input, acting);

  if (!session.ok) return session;

  const live = session.value;

  // Counted before the code is compared, right or wrong, each window by one
  // atomic increment: a concurrent burst gets no more comparisons than the
  // windows hold. The site-wide one bounds a guesser with many accounts and
  // addresses. It is counted last, so during a site-wide pause a real user's
  // refused tries still spend their per-user and per-address slots.
  const limited =
    (await limit(r, 'approve-user', live.userId, r.settings.approvalsPerUser, meta)) ??
    (await limit(
      r,
      'approve-ip',
      r.core.throttle.ipKey(meta.ip),
      r.settings.approvalsPerIp,
      meta,
    )) ??
    (await limit(r, 'approve-site', 'all', r.settings.approvalsSiteWide, meta));

  if (limited) return limited;

  const code = normalizeUserCode(input.userCode);
  const found = await r.logins.byUserCode(r.core.keyedHashes(USER_CODE_PURPOSE, code ?? NO_CODE));

  if (!code || !found) return invalid(r, live.userId, meta);

  return ok({ live, ...found });
}

/** The live session, through `requireActingSession` when `acting`; a refusal is recorded. */
async function sessionOf<A>(
  r: Runtime,
  input: DeviceCodeInput<A>,
  acting: boolean,
): Promise<AuthResult<StoredSession<A>>> {
  if (!acting) {
    const live = await liveSession(r, input.session);

    return live ? ok(live) : refused(r, 'session_expired', 'session_not_active', null, input.meta);
  }

  const checked = await r.core.requireActingSession(input.session);

  if (checked.ok) return ok(checked.value as StoredSession<A>);

  // A session the store does not hold live names no user the row can trust.
  const userId = checked.reason === 'session_not_active' ? null : input.session.userId;

  return refused(r, checked.code, checked.reason, userId, input.meta);
}

/**
 * The name of the login's client, if the app still lists it. A client
 * removed from `clients` after the login started is refused like an unknown
 * one at start (`unknown_client`), fail closed: the user is never told a
 * disabled client was approved, and an instance still on the old config
 * cannot mint for an approval made on the new one.
 */
async function configuredClient<A>(
  r: Runtime,
  found: Found<A>,
  meta: RequestMeta,
): Promise<AuthResult<string>> {
  const name = r.settings.clients.get(found.login.clientId);

  return name === undefined
    ? refused(r, 'forbidden', 'unknown_client', found.live.userId, meta)
    : ok(name);
}

/** What the code is asking for, for the approval screen. Decides nothing. */
export async function lookupDeviceLogin<A>(
  r: Runtime,
  input: DeviceCodeInput<A>,
): Promise<AuthResult<DeviceLoginView>> {
  const found = await find(r, input);

  if (!found.ok) return found;

  const client = await configuredClient(r, found.value, input.meta);

  return client.ok ? ok(loginView(r, found.value.login, input.meta)) : client;
}

export async function approveDeviceLogin<A>(
  r: Runtime,
  input: ApproveDeviceLoginInput<A>,
): Promise<AuthResult<DeviceDecision>> {
  const { meta } = input;

  // The live session and the throttles come first, so a refusal row below
  // names a user the store vouched for, and a malformed approval counts.
  const found = await find(r, input, true);

  if (!found.ok) return found;

  const { live, login, userCode, device } = found.value;
  const client = await configuredClient(r, found.value, meta);

  if (!client.ok) return client;

  // The scopes were fixed at start; an approval that names any is refused,
  // so a caller can never believe it narrowed or widened them.
  if ('scopes' in input) return refused(r, 'forbidden', 'scopes_fixed_at_start', live.userId, meta);

  if ((input.startedOnMyDevice as unknown) !== true)
    return refused(r, 'forbidden', 'confirmation_missing', live.userId, meta);

  const checked = r.keys
    ? await grantFor(r.keys, client.value, live, login, input)
    : await checkApprover(r, live, input);

  if (!checked.ok) return checked;

  const decided = await r.logins.decide(login, userCode, device, {
    kind: 'approved',
    userId: live.userId,
    sessionId: live.id,
    keyId: checked.value,
  });

  // Another decision, or the expiry, got there first. The grant made above
  // is voided: the device code (and the key id in the audit row) would
  // otherwise redeem it until it expires.
  if (!decided) {
    if (r.keys && checked.value) await r.keys.grants.voidGrant(checked.value, login.grantHash);

    return invalid(r, live.userId, meta);
  }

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
  keys: KeyCredential,
  client: string,
  live: StoredSession<A>,
  login: PendingLogin,
  input: ApproveDeviceLoginInput<A>,
): Promise<AuthResult<string>> {
  const grant = await keys.grants.authorizeCreation(
    {
      session: live,
      // Cut by whole characters: a split surrogate pair is not a name the key accepts.
      name: truncateText(`${client} on ${login.deviceName}`, 100),
      scopes: login.scopes,
      expiresIn: keys.expiresIn,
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
