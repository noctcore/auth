/**
 * Creating a key, in one request (`create`) or in two (`authorizeCreation`,
 * then `createFromGrant`, for a device-code login whose credential is minted
 * when the CLI polls, after the owner approved in the browser).
 *
 * Both paths run the same checks before anything is minted, in this order:
 * the session read live from the store, of an account the app has not
 * disabled (`requireActingSession`; a key has none, so a key can never
 * create a key), fresh authentication, the second factor through the
 * `beforeSensitiveAction` hooks (the two-factor plugin demands its step-up
 * or a code there, as for a password change), no two-factor standing (a
 * user who owes a factor, even in the grace window, makes no key that would
 * outlive the enforcement),
 * the owner live and active, the name, the scopes (each on the allowlist and
 * permitted to the owner now), the expiry (required, capped by `maxTtl`),
 * and room under `perUser` and `maxPerUser`.
 *
 * A grant is a one-time link token (`tokens.issueLink`): 256 random bits,
 * stored only as a SHA-256 with the checked request and the approving
 * session, consumed atomically by `createFromGrant`, which needs that session
 * still live and checks the owner, the scopes and the cap again. A grant
 * approved from a session that was then revoked (sign out, an email revert)
 * mints nothing.
 *
 * After the key is stored, the session (when there is one) and the cap are
 * read again: a revoke-all or a parallel create that raced the checks above
 * leaves no key behind.
 * It carries no right of its own beyond the key it was checked for, so the
 * redeeming side (a CLI poll, with no session) never needs a bypass.
 *
 * The secret exists only in the create result. It is never logged, never
 * put in an audit row and never part of an error.
 */
import { formatKey, newKeyId, newSecret } from './format';
import {
  allowed,
  limit,
  liveScopes,
  ownerPermits,
  refused,
  secretHash,
  view,
  type ApiKeyView,
  type Runtime,
} from './runtime';
import { DISABLED_REASON, firstRefusal } from '../../core/hooks';
import { apiKeyGrantPurpose } from '../../crypto/purposes';
import type { StoredApiKey } from '../../ports/api-keys';
import type { AuthUser, StoredSession } from '../../ports/stores';
import { describeError } from '../../shared/describe-error';
import { toMilliseconds, type Duration } from '../../shared/duration';
import { fail, ok, type AuthFailure, type AuthResult } from '../../shared/errors';
import { frozenUser, tryFrozenView } from '../../shared/frozen';
import type { RequestMeta } from '../../shared/meta';
import { LONE_SURROGATE } from '../../shared/text';

/** The action name the `beforeSensitiveAction` hooks and the audit rows see. */
export const CREATE_ACTION = 'api_key_create';

/** A grant: the key id it pins, a dot, the one-time token. */
const GRANT = /^([0-9a-f]{24})\.([0-9a-f]{64})$/u;

const MAX_NAME_LENGTH = 100;

export interface CreateApiKeyInput<A> {
  /** The owner's session, as `validateRequest` returned it: read again from the store. */
  readonly session: StoredSession<A>;
  /** The owner's label for the key, 1 to 100 characters. */
  readonly name: string;
  /** Scopes from the allowlist; an empty list makes a key that can do nothing. */
  readonly scopes: readonly string[];
  /**
   * How long the key lives, at most `maxTtl`. Required: `'never'` only with
   * `allowNonExpiring`.
   */
  readonly expiresIn: Duration | 'never';
  /** A second-factor code with the request, for an owner with a factor and no step-up in this session. */
  readonly secondFactor?: string;
  readonly meta: RequestMeta;
}

export interface CreatedApiKey {
  readonly key: ApiKeyView;
  /**
   * The whole key, `<prefix>_<id>_<secret>`. Shown here once and never
   * again: only its hash is stored. Hand it to the owner and keep it out of
   * logs.
   */
  readonly token: string;
}

export interface CreationGrant {
  /**
   * Redeem with `createFromGrant` before `expiresAt`, once. A bearer value
   * for one key: keep it server-side (in the device-code record), never send
   * it to the approving browser.
   */
  readonly grant: string;
  /** ms since the epoch. */
  readonly expiresAt: number;
  /** The key the grant will create, as it will be listed. */
  readonly key: {
    readonly id: string;
    readonly name: string;
    readonly scopes: readonly string[];
  };
}

/** A creation request every check passed. */
interface Plan {
  readonly owner: AuthUser;
  readonly id: string;
  readonly name: string;
  readonly scopes: readonly string[];
  /** Null for a key that never expires. */
  readonly ttlMs: number | null;
  /** The approving session's store key: it must still be live when the key is stored. */
  readonly sessionId: string;
}

/** Creates a key now and returns its secret, once. */
export async function createApiKey<A>(
  r: Runtime,
  input: CreateApiKeyInput<A>,
): Promise<AuthResult<CreatedApiKey>> {
  const plan = await prepare(r, input);

  return plan.ok ? mint(r, plan.value, input.meta) : plan;
}

/**
 * Runs every check `create` runs and returns a one-time grant for that key
 * instead of the key: for a device-code login, where the owner approves in
 * the browser now and the CLI receives the key when it polls.
 */
export async function authorizeCreation<A>(
  r: Runtime,
  input: CreateApiKeyInput<A>,
  /**
   * The SHA-256 of a grant token the caller derives from a secret it does
   * not store (the device-code plugin, from the device code), instead of a
   * token drawn here. The answer's `grant` is then the key id alone; the
   * redeemer appends `.<token>`. No stored row holds a redeemable grant.
   */
  tokenHash?: string,
): Promise<AuthResult<CreationGrant>> {
  const prepared = await prepare(r, input);

  if (!prepared.ok) return prepared;

  const plan = prepared.value;
  const purpose = apiKeyGrantPurpose(plan.id);

  const data = {
    name: plan.name,
    scopes: plan.scopes.join(' '),
    ttl: plan.ttlMs === null ? 'never' : String(plan.ttlMs),
    session: plan.sessionId,
  };

  const { token, expiresAt } =
    tokenHash === undefined
      ? await r.core.tokens.issueLink(purpose, plan.owner.id, r.settings.grantTtlMs, data)
      : {
          token: null,
          ...(await r.core.tokens.issueLinkToHash(
            purpose,
            plan.owner.id,
            r.settings.grantTtlMs,
            tokenHash,
            data,
          )),
        };

  await r.core.emit(
    {
      type: 'api_key.grant_issued',
      userId: plan.owner.id,
      data: { key: plan.id, scopes: plan.scopes.join(' ') },
    },
    input.meta,
  );

  return ok({
    grant: token === null ? plan.id : `${plan.id}.${token}`,
    expiresAt,
    key: { id: plan.id, name: plan.name, scopes: [...plan.scopes] },
  });
}

/**
 * Voids a grant issued to a token hash (`authorizeCreation` with
 * `tokenHash`) that will never be redeemed: the device-code approval that
 * lost its decision.
 */
export async function voidGrant(r: Runtime, keyId: string, tokenHash: string): Promise<void> {
  await r.core.tokens.voidLinkByHash(apiKeyGrantPurpose(keyId), tokenHash);
}

/**
 * Creates the key a grant was issued for, once. The grant is spent first;
 * then the approving session must still be live, and the owner, the scopes
 * and the cap are checked again, so a session revoked, or an owner disabled,
 * demoted or out of room since the approval gets no key.
 */
export async function createFromGrant(
  r: Runtime,
  input: { readonly grant: string; readonly meta: RequestMeta },
): Promise<AuthResult<CreatedApiKey>> {
  const { meta } = input;
  const grant: unknown = input.grant;
  const parsed = typeof grant === 'string' ? GRANT.exec(grant) : null;

  if (!parsed) return refused(r, 'invalid_token', 'grant_unknown', null, meta);

  const [, id = '', token = ''] = parsed;

  const redeemed = await r.core.tokens.redeemLink(apiKeyGrantPurpose(id), token);

  if (redeemed.status !== 'valid')
    return refused(
      r,
      'invalid_token',
      `grant_${redeemed.status}`,
      'namedUserId' in redeemed ? redeemed.namedUserId : null,
      meta,
    );

  const { userId, data } = redeemed;
  const sessionId = data['session'] ?? '';

  const approving = sessionId ? await r.core.sessions.findActive(sessionId) : null;

  if (approving?.userId !== userId)
    return refused(r, 'invalid_token', 'grant_session_ended', userId, meta);

  const owner = await activeOwner(r, userId, meta);

  if (!owner.ok) return owner;

  // The approving session's standing now: a factor the owner came to owe
  // since the approval (a requirement switched on) stops the key too.
  const views = handedOver(r, owner.value, approving);

  if (!views.ok) return refused(r, views.code, views.reason, userId, meta);

  const owed = await factorOwed(r, views.value.session, meta);

  if (owed) return enrollmentRefusal(r, owed, userId, meta);

  // So does an action the owner came to owe since the approval.
  const actions = await r.core.refusePendingActions(userId);

  if (actions) return refused(r, actions.code, actions.reason, userId, meta);

  const scopes = data['scopes'] ? data['scopes'].split(' ') : [];

  if (
    liveScopes(r, scopes).length !== scopes.length ||
    !(await ownerPermits(r, owner.value, scopes))
  )
    return refused(r, 'forbidden', 'scope_not_permitted', userId, meta);

  // The expiry rules may have tightened since the approval.
  const ttlMs = data['ttl'] === 'never' ? null : Number(data['ttl']);

  if (ttlMs === null ? !r.settings.allowNonExpiring : ttlMs > r.settings.maxTtlMs)
    return refused(r, 'forbidden', 'invalid_expiry', userId, meta);

  const full = await atCapacity(r, userId, meta);

  if (full) return full;

  return mint(
    r,
    { owner: owner.value, id, name: data['name'] as string, scopes, ttlMs, sessionId },
    meta,
  );
}

/** Every check before a key may be created. */
async function prepare<A>(r: Runtime, input: CreateApiKeyInput<A>): Promise<AuthResult<Plan>> {
  const { meta } = input;
  const acting = await r.core.requireActingSession(input.session, { fresh: true });

  if (!acting.ok)
    return refused(
      r,
      acting.code,
      acting.reason,
      // A session the store does not hold live names no user the row can trust.
      acting.reason === 'session_not_active' ? null : input.session.userId,
      meta,
    );

  const live = acting.value;
  const owner = await activeOwner(r, live.userId, meta);

  if (!owner.ok) return owner;

  // Frozen views, id and email pinned: no hook can steer a later hook's
  // check, or the key minted after them, at another account or session.
  const views = handedOver(r, owner.value, live);

  if (!views.ok) return refused(r, views.code, views.reason, live.userId, meta);

  const { user, session } = views.value;

  // Refused second-factor attempts have a window of their own, read before
  // the hooks and counted only on a refusal: a wrong code never spends the
  // owner's create budget, and guessing codes here is still capped (on top
  // of whatever the second-factor plugin limits itself).
  const stepUps = await r.core.throttle.peek(`api-key-step-up:${user.id}`, r.settings.perUser);

  if (!stepUps.allowed)
    return fail('rate_limited', 'rate_limited:api-key-step-up', {
      retryAfterSeconds: stepUps.retryAfterSeconds,
    });

  const refusal = await firstRefusal(r.core.hooks.beforeSensitiveAction, {
    user,
    session,
    action: CREATE_ACTION,
    secondFactor: input.secondFactor,
    meta,
  });

  if (refusal) {
    const hit = await r.core.throttle.hit(`api-key-step-up:${user.id}`, r.settings.perUser);

    // One audit row when this refusal fills the window.
    if (hit.count === r.settings.perUser.limit)
      await r.core.emit({ type: 'rate_limit.exceeded', reason: 'api-key-step-up' }, meta);

    return refused(r, refusal.code, refusal.reason, user.id, meta);
  }

  const limited = await limit(r, 'user', user.id, r.settings.perUser, meta);

  if (limited) return limited;

  const owed = await factorOwed(r, session, meta);

  if (owed) return enrollmentRefusal(r, owed, user.id, meta);

  const request = await checkRequest(r, user, input);

  if (!request.ok) return request;

  const full = await atCapacity(r, user.id, meta);

  if (full) return full;

  return ok({ owner: user, id: newKeyId(r.core.random), sessionId: live.id, ...request.value });
}

/** The refusal for an owner who owes a second factor. */
function enrollmentRefusal(
  r: Runtime,
  owed: 'grace' | 'enrollment-only',
  userId: string,
  meta: RequestMeta,
): Promise<AuthFailure> {
  return refused(
    r,
    'two_factor_enrollment_required',
    owed === 'grace' ? 'enrollment_pending' : 'enrollment_only',
    userId,
    meta,
  );
}

/** The session as the hooks take it. */
type HookSession = Parameters<Runtime['core']['hooks']['sessionStanding'][number]>[0]['session'];

/** Frozen views of the owner and the session for the hooks; a refusal is logged. */
function handedOver(
  r: Runtime,
  owner: AuthUser,
  session: StoredSession<unknown>,
): AuthResult<{ readonly user: AuthUser; readonly session: HookSession }> {
  const user = frozenUser(owner);

  if (!user.ok) return unfrozen(r, user.reason);

  // The hooks type attributes as the app's own; the view is of this session.
  const view = tryFrozenView(session as HookSession);

  if (!view.ok) return unfrozen(r, `session_${view.reason}`);

  return ok({ user: user.value, session: view.value });
}

function unfrozen(r: Runtime, reason: string): AuthFailure {
  r.core.logger.error('A user or session handed to the hooks could not be frozen; refused', {
    context: 'api-key-create',
    reason,
  });

  return fail('forbidden', reason);
}

/** The name, the scopes and the expiry asked for, checked. */
async function checkRequest<A>(
  r: Runtime,
  user: AuthUser,
  input: CreateApiKeyInput<A>,
): Promise<AuthResult<Pick<Plan, 'name' | 'scopes' | 'ttlMs'>>> {
  const { meta } = input;
  const name: unknown = input.name;

  if (
    typeof name !== 'string' ||
    name.trim().length === 0 ||
    name.length > MAX_NAME_LENGTH ||
    // Control characters would break a log line or a list the name is shown in.
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001f\u007f]/u.test(name) ||
    // Not text: the grant's JSON data and the key row cannot hold it as typed.
    LONE_SURROGATE.test(name)
  )
    return refused(r, 'forbidden', 'invalid_name', user.id, meta);

  const asked: unknown = input.scopes;

  if (!Array.isArray(asked) || !asked.every((scope) => typeof scope === 'string'))
    return refused(r, 'forbidden', 'invalid_scopes', user.id, meta);

  const scopes = [...new Set(asked)];

  if (liveScopes(r, scopes).length !== scopes.length)
    return refused(r, 'forbidden', 'unknown_scope', user.id, meta);

  if (!(await ownerPermits(r, user, scopes)))
    return refused(r, 'forbidden', 'scope_not_permitted', user.id, meta);

  const ttlMs = expiry(r, input.expiresIn);

  if (ttlMs === undefined) return refused(r, 'forbidden', 'invalid_expiry', user.id, meta);

  return ok({ name, scopes, ttlMs });
}

/** The key's lifetime in ms, null for `'never'` when allowed, undefined when refused. */
function expiry(r: Runtime, expiresIn: unknown): number | null | undefined {
  if (expiresIn === 'never') return r.settings.allowNonExpiring ? null : undefined;

  let ttlMs: number;

  try {
    ttlMs = toMilliseconds(expiresIn as Duration);
  } catch {
    return undefined;
  }

  return ttlMs > 0 && ttlMs <= r.settings.maxTtlMs ? ttlMs : undefined;
}

/** The owner as the user store holds them now, refused when gone or not active. */
async function activeOwner(
  r: Runtime,
  userId: string,
  meta: RequestMeta,
): Promise<AuthResult<AuthUser>> {
  const user = await r.core.users.findById(userId);

  if (!user) return refused(r, 'forbidden', 'owner_missing', userId, meta);

  if (await r.core.isAccountDisabled(user.id))
    return refused(r, 'forbidden', DISABLED_REASON, userId, meta);

  if (!(await allowed(r, 'owner', () => r.settings.isActive(user))))
    return refused(r, 'forbidden', 'owner_inactive', userId, meta);

  return ok(user);
}

/**
 * The two-factor standing of this session, when a `sessionStanding` hook
 * says its user owes a factor (the two-factor plugin's enforcement): in the
 * grace window or already confined to enrollment. Null when none does.
 */
async function factorOwed(
  r: Runtime,
  session: HookSession,
  meta: RequestMeta,
): Promise<'grace' | 'enrollment-only' | null> {
  let owed: 'grace' | 'enrollment-only' | null = null;

  for (const hook of r.core.hooks.sessionStanding) {
    const state = (await hook({ session, meta }))?.twoFactor?.state;

    if (state === 'enrollment-only') return state;
    if (state === 'grace') owed = state;
  }

  return owed;
}

/** Whether the session with this store key is live and still this user's. */
async function sessionLive(r: Runtime, sessionId: string, userId: string): Promise<boolean> {
  const live = await r.core.sessions.findActive(sessionId);

  return live?.userId === userId;
}

/** A refusal when the user already holds `maxPerUser` keys. */
async function atCapacity(
  r: Runtime,
  userId: string,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  const held = await r.store.listByUser(userId);

  return held.length >= r.settings.maxPerUser
    ? refused(r, 'forbidden', 'too_many_keys', userId, meta)
    : null;
}

/** Why a key just stored must go again: its session ended or the owner is over the cap. */
async function settled(
  r: Runtime,
  plan: Plan,
): Promise<
  | { readonly code: 'session_expired'; readonly reason: 'session_not_active' }
  | { readonly code: 'forbidden'; readonly reason: 'too_many_keys' }
  | null
> {
  if (!(await sessionLive(r, plan.sessionId, plan.owner.id)))
    return { code: 'session_expired', reason: 'session_not_active' };

  const held = await r.store.listByUser(plan.owner.id);

  return held.length > r.settings.maxPerUser
    ? { code: 'forbidden', reason: 'too_many_keys' }
    : null;
}

/**
 * Deletes a key the re-check after its write refused. The store is asked
 * twice; after a second failure an error log and an `api_key.refused` row
 * name the key for the app to revoke, and the error is thrown: the caller
 * never got the secret, but the row must not stay unnoticed.
 */
async function revokeRefused(
  r: Runtime,
  key: StoredApiKey,
  cause: string,
  meta: RequestMeta,
): Promise<void> {
  try {
    await r.store.revoke(key.userId, key.id);
  } catch {
    try {
      await r.store.revoke(key.userId, key.id);
    } catch (error) {
      r.core.logger.error('apiKeys: a refused key was not deleted; revoke it', {
        userId: key.userId,
        key: key.id,
        error: describeError(error),
      });

      await r.core.emit(
        {
          type: 'api_key.refused',
          userId: key.userId,
          reason: 'refused_key_not_deleted',
          data: { key: key.id, cause },
        },
        meta,
      );

      throw error;
    }
  }
}

/** Stores the key and returns it with its secret. */
async function mint(r: Runtime, plan: Plan, meta: RequestMeta): Promise<AuthResult<CreatedApiKey>> {
  const secret = newSecret(r.core.random);
  const now = r.core.clock.now();

  const key: StoredApiKey = {
    id: plan.id,
    userId: plan.owner.id,
    name: plan.name,
    hash: secretHash(secret),
    scopes: [...plan.scopes],
    createdAt: now,
    expiresAt: plan.ttlMs === null ? null : now + plan.ttlMs,
    lastUsedAt: null,
  };

  // The id was just drawn (96 random bits) or pinned by a grant spent above:
  // a taken id is a collision or a replay, never a reason to mint anyway.
  if (!(await r.store.create(key)))
    return refused(r, 'invalid_token', 'key_id_taken', plan.owner.id, meta);

  // Read again now that the key exists: a revoke-all that ran during the
  // checks, or parallel creates past the cap, must not leave it behind.
  const after = await settled(r, plan);

  if (after) {
    await revokeRefused(r, key, after.reason, meta);

    return refused(r, after.code, after.reason, plan.owner.id, meta);
  }

  await r.core.emit(
    {
      type: 'api_key.created',
      userId: plan.owner.id,
      data: {
        key: key.id,
        scopes: key.scopes.join(' '),
        expiresAt: key.expiresAt ?? 'never',
      },
    },
    meta,
  );

  return ok({ key: view(r, key), token: formatKey(r.settings.prefix, key.id, secret) });
}
