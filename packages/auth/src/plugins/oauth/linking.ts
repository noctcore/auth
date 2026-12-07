/**
 * Who a provider identity signs in as, and the account list of a signed-in
 * user.
 *
 * The identity is always the provider and its subject, never the address.
 * An address only decides between three answers, and only for a subject no
 * account holds yet:
 *
 * | The address at the provider             | What happens                                   |
 * | --------------------------------------- | ---------------------------------------------- |
 * | no address, or unverified               | refused (`oauth_failed`)                       |
 * | verified, no local account              | a new passwordless account, verified, linked   |
 * | verified, held for an email change      | refused (`oauth_link_required`)                |
 * | verified, local account                 | linked only when `autoLink` is on, the local   |
 * |                                         | address is verified too and the account has no |
 * |                                         | second factor; else `oauth_link_required`      |
 *
 * Linking from inside a session needs fresh authentication and a verified
 * local address, and ignores the provider's address entirely. A permanently
 * locked account signs in with no provider. Every sign-in goes through
 * `issueSession` (`via: 'oauth'`), after the `loginChallenge` hooks, so a
 * second factor is still asked for.
 */
import type { ProviderIdentity, ProviderTokens } from './provider';
import { refused, type Runtime } from './runtime';
import type { IssuedSession } from '../../core/plugin-context';
import type { AuthUser, StoredSession } from '../../ports/stores';
import type { StoredProviderAccount, StoredProviderTokens } from '../../ports/provider-accounts';
import { describeError } from '../../shared/describe-error';
import { ok, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

/** What a finished callback did. Redirect to `returnTo` in every case. */
export type OAuthOutcome<A> =
  | {
      readonly kind: 'session';
      readonly session: IssuedSession<A>;
      readonly returnTo: string;
      /** A new account was created for this sign-in. */
      readonly created: boolean;
    }
  | {
      /** A second factor is due: finish through the two-factor plugin, then redirect. */
      readonly kind: 'challenge';
      readonly challenge: string;
      readonly methods: readonly string[];
      readonly returnTo: string;
    }
  | {
      /** The provider was linked to the signed-in account; no session was issued. */
      readonly kind: 'linked';
      readonly provider: string;
      readonly returnTo: string;
    };

/** A linked account as `accounts` lists it: never a token. */
export interface LinkedAccount {
  readonly provider: string;
  /** ms since the epoch. */
  readonly createdAt: number;
}

export interface UnlinkInput<A> {
  readonly session: StoredSession<A>;
  readonly provider: string;
  readonly meta: RequestMeta;
}

export interface ProviderTokensInput<A> {
  readonly session: StoredSession<A>;
  readonly provider: string;
}

const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder('utf-8', { fatal: true });

/** Any `secondFactorActive` hook answering true, or throwing, counts as a second factor. */
async function hasSecondFactor(r: Runtime, user: AuthUser): Promise<boolean> {
  for (const hook of r.core.hooks.secondFactorActive) {
    try {
      if ((await hook({ user })) === true) return true;
    } catch (error) {
      r.core.logger.error('A secondFactorActive hook threw; counting it as a second factor', {
        userId: user.id,
        error: describeError(error),
      });

      return true;
    }
  }

  return false;
}

async function encryptTokens(
  r: Runtime,
  userId: string,
  tokens: ProviderTokens,
): Promise<StoredProviderTokens> {
  const { cipher } = r.settings;

  if (!cipher) return { accessToken: null, refreshToken: null, accessTokenExpiresAt: null };

  return {
    accessToken: await cipher.encrypt(utf8.encode(tokens.accessToken), { userId }),
    refreshToken:
      tokens.refreshToken === null
        ? null
        : await cipher.encrypt(utf8.encode(tokens.refreshToken), { userId }),
    accessTokenExpiresAt: tokens.accessTokenExpiresAt,
  };
}

async function link(
  r: Runtime,
  provider: string,
  identity: ProviderIdentity,
  userId: string,
  meta: RequestMeta,
): Promise<boolean> {
  const account: StoredProviderAccount = {
    provider,
    subject: identity.subject,
    userId,
    createdAt: r.core.clock.now(),
    ...(await encryptTokens(r, userId, identity.tokens)),
  };

  if (!(await r.store.link(account))) return false;

  await r.core.emit({ type: 'oauth.linked', userId, data: { provider } }, meta);

  return true;
}

/** Signs a user in: the permanent lock, then the challenge hooks, then the one seam. */
async function signIn<A>(
  r: Runtime,
  user: AuthUser,
  input: {
    provider: string;
    rememberMe: boolean;
    returnTo: string;
    created: boolean;
    meta: RequestMeta;
  },
): Promise<AuthResult<OAuthOutcome<A>>> {
  const { core } = r;
  const { meta, rememberMe, returnTo } = input;

  if (await core.throttle.isPermanentlyLocked(user.id))
    return refused(r, 'account_locked', 'permanently_locked', meta, user.id);

  const epoch = await core.sessions.readEpoch(user.id);
  const issue = { via: 'oauth', meta, rememberMe, epoch } as const;

  if (core.hooks.loginChallenge.length > 0) {
    const refusal = await core.refuseBeforeChallenge(user, issue);

    if (refusal) return refusal;
  }

  for (const hook of core.hooks.loginChallenge) {
    const challenge = await hook({ user, rememberMe, epoch, meta });

    if (!challenge) continue;

    const methods = challenge.methods.join(',');

    await core.emit(
      { type: 'login.challenge', userId: user.id, data: { methods, provider: input.provider } },
      meta,
    );

    return ok({
      kind: 'challenge',
      challenge: challenge.challenge,
      methods: challenge.methods,
      returnTo,
    });
  }

  const issued = await core.issueSession(user, issue);

  if (!issued.ok) return issued;

  await core.emit(
    { type: 'login.success', userId: user.id, data: { provider: input.provider } },
    meta,
  );

  return ok({
    kind: 'session',
    session: issued.value as IssuedSession<A>,
    returnTo,
    created: input.created,
  });
}

export interface LoginInput {
  readonly provider: string;
  readonly identity: ProviderIdentity;
  readonly rememberMe: boolean;
  readonly returnTo: string;
  readonly meta: RequestMeta;
}

/** The sign-in intent of a callback: resolve the identity to a user, then sign in. */
export async function loginWithIdentity<A>(
  r: Runtime,
  input: LoginInput,
): Promise<AuthResult<OAuthOutcome<A>>> {
  const { core, store, settings } = r;
  const { provider, identity, meta } = input;
  const existing = await store.find(provider, identity.subject);

  if (existing) {
    const user = await core.users.findById(existing.userId);

    if (!user) return refused(r, 'oauth_failed', 'user_missing', meta, existing.userId);

    if (settings.cipher)
      await store.setTokens(
        provider,
        identity.subject,
        await encryptTokens(r, user.id, identity.tokens),
      );

    return signIn(r, user, { ...input, created: false });
  }

  const email = core.normalizeEmail(identity.email);

  if (!email) return refused(r, 'oauth_failed', 'provider_email_missing', meta);

  // An address the provider does not vouch for never names an account here:
  // not one to link to, and not a new one (a pre-hijacker's provider account
  // would keep a way in after the real owner took the address back).
  if (!identity.emailVerified) return refused(r, 'oauth_failed', 'provider_email_unverified', meta);

  const found = await core.findCredentialByEmail(email);

  if (found) {
    const linkRefused = (reason: string) =>
      refused(r, 'oauth_link_required', reason, meta, found.id, 'oauth.link_refused');

    if (!settings.autoLink) return linkRefused('auto_link_off');
    if (!found.emailVerified) return linkRefused('local_email_unverified');

    const { passwordHash: _passwordHash, ...user } = found;

    if (await hasSecondFactor(r, user)) return linkRefused('second_factor_active');
    if ((await store.listByUser(user.id)).some((account) => account.provider === provider))
      return linkRefused('provider_already_linked');
    if (!(await link(r, provider, identity, user.id, meta)))
      return refused(
        r,
        'oauth_account_in_use',
        'link_conflict',
        meta,
        user.id,
        'oauth.link_refused',
      );

    return signIn(r, user, { ...input, created: false });
  }

  if (await core.isAddressHeld(email))
    return refused(r, 'oauth_link_required', 'address_held', meta, undefined, 'oauth.link_refused');

  const created = await core.users.create({ email, passwordHash: null });

  // An account appeared for the address between the lookup and here.
  if (!created)
    return refused(r, 'oauth_link_required', 'email_in_use', meta, undefined, 'oauth.link_refused');

  const verified = await markVerified(r, created.id, email);
  const user: AuthUser = { ...created, emailVerified: verified };

  if (!(await link(r, provider, identity, user.id, meta)))
    return refused(r, 'oauth_account_in_use', 'link_conflict', meta, user.id, 'oauth.link_refused');

  for (const hook of core.hooks.afterRegister) await hook({ user, meta });

  await core.emit({ type: 'register.created', userId: user.id, data: { provider } }, meta);

  return signIn(r, user, { ...input, created: true });
}

/** The verified mark of a new account: false when the store refuses or fails it. */
async function markVerified(
  r: Runtime,
  userId: string,
  email: Parameters<Runtime['core']['users']['markEmailVerified']>[1],
): Promise<boolean> {
  try {
    return await r.core.users.markEmailVerified(userId, email);
  } catch (error) {
    r.core.logger.error('Marking a provider-verified address verified failed', {
      userId,
      error: describeError(error),
    });

    return false;
  }
}

export interface LinkInput<A> {
  readonly provider: string;
  readonly identity: ProviderIdentity;
  /** The session the flow was started from; the callback must be handed the same one. */
  readonly session: StoredSession<A> | null | undefined;
  readonly userId: string;
  readonly sessionId: string;
  readonly returnTo: string;
  readonly meta: RequestMeta;
}

/** The link intent of a callback: the same signed-in, freshly authenticated user, then the link. */
export async function linkIdentity<A>(
  r: Runtime,
  input: LinkInput<A>,
): Promise<AuthResult<OAuthOutcome<A>>> {
  const { core, store } = r;
  const { provider, identity, session, meta } = input;

  if (!session || session.id !== input.sessionId || session.userId !== input.userId)
    return refused(
      r,
      'session_expired',
      'link_session_mismatch',
      meta,
      input.userId,
      'oauth.link_refused',
    );

  const live = await core.requireFreshLiveSession(session);

  if (!live.ok) return live;

  const user = await core.users.findById(input.userId);

  if (!user) return refused(r, 'session_expired', 'user_missing', meta, input.userId);
  if (!user.emailVerified)
    return refused(r, 'forbidden', 'email_unverified', meta, user.id, 'oauth.link_refused');

  const existing = await store.find(provider, identity.subject);

  if (existing?.userId === user.id)
    return ok({ kind: 'linked', provider, returnTo: input.returnTo });
  if (existing)
    return refused(
      r,
      'oauth_account_in_use',
      'subject_linked_elsewhere',
      meta,
      user.id,
      'oauth.link_refused',
    );
  if (!(await link(r, provider, identity, user.id, meta)))
    return refused(r, 'oauth_account_in_use', 'link_conflict', meta, user.id, 'oauth.link_refused');

  return ok({ kind: 'linked', provider, returnTo: input.returnTo });
}

/**
 * Removes the signed-in user's account of a provider. Needs fresh
 * authentication. A user without a password keeps at least one account,
 * decided by the store in one atomic step.
 */
export async function unlink<A>(r: Runtime, input: UnlinkInput<A>): Promise<AuthResult<void>> {
  const { core, store } = r;
  const { meta } = input;
  const live = await core.requireFreshLiveSession(input.session);

  if (!live.ok) return live;

  const userId = live.value.userId;
  const credential = await core.users.findCredentialById(userId);

  if (!credential) return refused(r, 'session_expired', 'user_missing', meta, userId);

  const result = await store.unlink({
    userId,
    provider: String(input.provider),
    requireAnother: credential.passwordHash === null,
  });

  if (result === 'missing') return refused(r, 'forbidden', 'not_linked', meta, userId);
  if (result === 'last')
    return refused(r, 'last_sign_in_method', 'last_sign_in_method', meta, userId);

  await core.emit(
    { type: 'oauth.unlinked', userId, data: { provider: String(input.provider) } },
    meta,
  );

  return ok(undefined);
}

/** The live session's user id, or a `session_expired` failure. */
async function liveUser<A>(r: Runtime, session: StoredSession<A>): Promise<AuthResult<string>> {
  const live = await r.core.confirmLiveSession(session);

  return live
    ? ok(live.userId)
    : refused(r, 'session_expired', 'session_not_live', undefined, session.userId);
}

/** The signed-in user's linked accounts, without tokens. */
export async function accounts<A>(
  r: Runtime,
  session: StoredSession<A>,
): Promise<AuthResult<LinkedAccount[]>> {
  const user = await liveUser(r, session);

  if (!user.ok) return user;

  const listed = await r.store.listByUser(user.value);

  return ok(listed.map(({ provider, createdAt }) => ({ provider, createdAt })));
}

/**
 * The provider tokens kept for the signed-in user's account, decrypted, or
 * null when none are kept (`tokens` off, or no account of the provider).
 */
export async function providerTokens<A>(
  r: Runtime,
  input: ProviderTokensInput<A>,
): Promise<AuthResult<ProviderTokens | null>> {
  const user = await liveUser(r, input.session);

  if (!user.ok) return user;

  const { cipher } = r.settings;

  const account = (await r.store.listByUser(user.value)).find(
    (held) => held.provider === input.provider,
  );

  if (!cipher || !account?.accessToken) return ok(null);

  const decrypt = async (value: string) =>
    fromUtf8.decode(await cipher.decrypt(value, { userId: user.value }));

  return ok({
    accessToken: await decrypt(account.accessToken),
    refreshToken: account.refreshToken === null ? null : await decrypt(account.refreshToken),
    accessTokenExpiresAt: account.accessTokenExpiresAt,
  });
}
