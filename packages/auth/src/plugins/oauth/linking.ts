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
 * locked account signs in with no provider, and an account the
 * `beforeSessionCreate` hooks refuse gains no link from an auto-link. Every
 * sign-in goes through `issueSession` (`via: 'oauth'`), after the
 * `loginChallenge` hooks, so a second factor is still asked for.
 *
 * Every link to an existing account mails its owner (`provider-linked`). An
 * account recovery (`email-reverted`, `password-reset`) removes every link
 * (`dropLinks`): one an intruder added while holding the account must not
 * outlive the recovery.
 *
 * A stored account remembers the provider's issuer; a sign-in after it
 * changed is refused. Kept provider tokens are sealed with the provider, the
 * subject and the field inside the plaintext, so a ciphertext moved to
 * another row, field or table does not open.
 */
import type { ProviderIdentity, ProviderTokens } from './provider';
import { refused, type Runtime } from './runtime';
import type { IssuedSession } from '../../core/plugin-context';
import { mailMeta } from '../../ports/mail';
import type { StoredProviderAccount, StoredProviderTokens } from '../../ports/provider-accounts';
import type { AuthUser, StoredSession } from '../../ports/stores';
import type { SecretCipher } from '../../ports/two-factor';
import { describeError } from '../../shared/describe-error';
import { ok, type AuthFailure, type AuthResult } from '../../shared/errors';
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
      /**
       * A second factor is due: finish through the two-factor plugin, then
       * redirect to `returnTo`. Carry it through the challenge page yourself.
       */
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

/** The provider of a callback: its id and the issuer it is configured with. */
export interface ProviderRef {
  readonly id: string;
  readonly issuer: string | null;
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

/** The purpose a sealed provider token names, so no other ciphertext of the app passes for one. */
const TOKEN_PURPOSE = 'oauth-token';

type TokenField = 'access' | 'refresh';

/** What a sealed token is bound to. */
interface TokenBinding {
  readonly userId: string;
  readonly provider: string;
  readonly subject: string;
}

/**
 * The cipher's context and the plaintext both name the purpose, the provider,
 * the subject and the field. A cipher that binds only `userId` still refuses
 * a swap: the plaintext check in `openToken` fails for a ciphertext from
 * another row, field or table (a TOTP secret has no such plaintext at all).
 */
function tokenContext(binding: TokenBinding, field: TokenField) {
  return { ...binding, purpose: TOKEN_PURPOSE, field };
}

async function sealToken(
  cipher: SecretCipher,
  binding: TokenBinding,
  field: TokenField,
  token: string,
): Promise<string> {
  const { provider, subject } = binding;

  const plaintext = JSON.stringify({
    v: 1,
    purpose: TOKEN_PURPOSE,
    provider,
    subject,
    field,
    token,
  });

  return cipher.encrypt(utf8.encode(plaintext), tokenContext(binding, field));
}

/** The token, or null when the ciphertext does not open or was sealed for anything else. */
async function openToken(
  cipher: SecretCipher,
  binding: TokenBinding,
  field: TokenField,
  ciphertext: string,
): Promise<string | null> {
  let sealed: unknown;

  try {
    sealed = JSON.parse(
      fromUtf8.decode(await cipher.decrypt(ciphertext, tokenContext(binding, field))),
    );
  } catch {
    return null;
  }

  if (typeof sealed !== 'object' || sealed === null) return null;

  const fields = sealed as Record<string, unknown>;

  const bound =
    fields['v'] === 1 &&
    fields['purpose'] === TOKEN_PURPOSE &&
    fields['provider'] === binding.provider &&
    fields['subject'] === binding.subject &&
    fields['field'] === field;

  const token = fields['token'];

  return bound && typeof token === 'string' ? token : null;
}

async function sealTokens(
  r: Runtime,
  binding: TokenBinding,
  tokens: ProviderTokens,
): Promise<StoredProviderTokens> {
  const { cipher } = r.settings;

  if (!cipher) return { accessToken: null, refreshToken: null, accessTokenExpiresAt: null };

  return {
    accessToken: await sealToken(cipher, binding, 'access', tokens.accessToken),
    refreshToken:
      tokens.refreshToken === null
        ? null
        : await sealToken(cipher, binding, 'refresh', tokens.refreshToken),
    accessTokenExpiresAt: tokens.accessTokenExpiresAt,
  };
}

/** Writes the link. `mail`: tell the owner of an existing account. */
async function link(
  r: Runtime,
  provider: ProviderRef,
  identity: ProviderIdentity,
  user: AuthUser,
  meta: RequestMeta,
  options: { readonly mail: boolean },
): Promise<boolean> {
  const binding = { userId: user.id, provider: provider.id, subject: identity.subject };

  const account: StoredProviderAccount = {
    provider: provider.id,
    subject: identity.subject,
    userId: user.id,
    issuer: provider.issuer,
    createdAt: r.core.clock.now(),
    ...(await sealTokens(r, binding, identity.tokens)),
  };

  if (!(await r.store.link(account))) return false;

  await r.core.emit(
    { type: 'oauth.linked', userId: user.id, data: { provider: provider.id } },
    meta,
  );

  if (options.mail)
    r.core.mail({
      type: 'provider-linked',
      to: user.email,
      userId: user.id,
      provider: provider.id,
      at: new Date(r.core.clock.now()),
      ...mailMeta(meta),
    });

  return true;
}

/** A stored account whose provider's issuer changed since it was linked: refused, loudly. */
async function issuerChanged(
  r: Runtime,
  existing: StoredProviderAccount,
  provider: ProviderRef,
  meta: RequestMeta,
): Promise<AuthFailure | null> {
  if (existing.issuer === provider.issuer) return null;

  r.core.logger.error(
    'oauth: the provider issuer changed since this account was linked; the sign-in is refused',
    { provider: provider.id, userId: existing.userId },
  );

  return refused(r, 'oauth_failed', 'issuer_changed', meta, existing.userId);
}

interface IssueOptions {
  readonly via: 'oauth';
  readonly meta: RequestMeta;
  readonly rememberMe: boolean;
  readonly epoch: Awaited<ReturnType<Runtime['core']['sessions']['readEpoch']>>;
}

/**
 * The checks before a session, or before an auto-link: the permanent lock,
 * then (when a challenge may follow, or `always`) the `beforeSessionCreate`
 * hooks with `beforeChallenge: true`.
 */
async function admit(
  r: Runtime,
  user: AuthUser,
  input: { readonly rememberMe: boolean; readonly meta: RequestMeta },
  always: boolean,
): Promise<AuthResult<IssueOptions>> {
  const { core } = r;
  const { meta, rememberMe } = input;

  if (await core.throttle.isPermanentlyLocked(user.id))
    return refused(r, 'account_locked', 'permanently_locked', meta, user.id);

  const epoch = await core.sessions.readEpoch(user.id);
  const issue: IssueOptions = { via: 'oauth', meta, rememberMe, epoch };

  if (always || core.hooks.loginChallenge.length > 0) {
    const refusal = await core.refuseBeforeChallenge(user, issue);

    if (refusal) return refusal;
  }

  return ok(issue);
}

/**
 * Signs a user in: the permanent lock and the refusals (unless `admitted`
 * says they already ran), then the challenge hooks, then the one seam.
 */
async function signIn<A>(
  r: Runtime,
  user: AuthUser,
  input: {
    readonly provider: ProviderRef;
    readonly rememberMe: boolean;
    readonly returnTo: string;
    readonly created: boolean;
    readonly meta: RequestMeta;
    readonly admitted?: IssueOptions;
  },
): Promise<AuthResult<OAuthOutcome<A>>> {
  const { core } = r;
  const { meta, rememberMe, returnTo } = input;
  let issue = input.admitted;

  if (!issue) {
    const admitted = await admit(r, user, input, false);

    if (!admitted.ok) return admitted;

    issue = admitted.value;
  }

  for (const hook of core.hooks.loginChallenge) {
    const challenge = await hook({ user, rememberMe, epoch: issue.epoch, meta });

    if (!challenge) continue;

    const methods = challenge.methods.join(',');

    await core.emit(
      { type: 'login.challenge', userId: user.id, data: { methods, provider: input.provider.id } },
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
    { type: 'login.success', userId: user.id, data: { provider: input.provider.id } },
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
  readonly provider: ProviderRef;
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
  const existing = await store.find(provider.id, identity.subject);

  if (existing) {
    const changed = await issuerChanged(r, existing, provider, meta);

    if (changed) return changed;

    const user = await core.users.findById(existing.userId);

    if (!user) return refused(r, 'oauth_failed', 'user_missing', meta, existing.userId);

    if (settings.cipher)
      await store.setTokens(
        provider.id,
        identity.subject,
        await sealTokens(
          r,
          { userId: user.id, provider: provider.id, subject: identity.subject },
          identity.tokens,
        ),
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
    if ((await store.listByUser(user.id)).some((account) => account.provider === provider.id))
      return linkRefused('provider_already_linked');

    // A refused account gains no sign-in method: the lock and the hooks run before the link.
    const admitted = await admit(r, user, input, true);

    if (!admitted.ok) return admitted;

    if (!(await link(r, provider, identity, user, meta, { mail: true })))
      return refused(
        r,
        'oauth_account_in_use',
        'link_conflict',
        meta,
        user.id,
        'oauth.link_refused',
      );

    return signIn(r, user, { ...input, created: false, admitted: admitted.value });
  }

  if (await core.isAddressHeld(email))
    return refused(r, 'oauth_link_required', 'address_held', meta, undefined, 'oauth.link_refused');

  const created = await core.users.create({ email, passwordHash: null });

  // An account appeared for the address between the lookup and here.
  if (!created)
    return refused(r, 'oauth_link_required', 'email_in_use', meta, undefined, 'oauth.link_refused');

  // The registration is finished before the link: if the link then fails (a
  // race on the subject, a store error), what is left is an ordinary verified
  // account whose `afterRegister` hooks ran, which the mailbox owner recovers
  // through a password reset; never a half-made one.
  const verified = await markVerified(r, created.id, email);
  const user: AuthUser = { ...created, emailVerified: verified };

  for (const hook of core.hooks.afterRegister) await hook({ user, meta });

  await core.emit(
    { type: 'register.created', userId: user.id, data: { provider: provider.id } },
    meta,
  );

  // A new account: there is no earlier owner to warn, so no mail.
  if (!(await link(r, provider, identity, user, meta, { mail: false })))
    return refused(r, 'oauth_account_in_use', 'link_conflict', meta, user.id, 'oauth.link_refused');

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
  readonly provider: ProviderRef;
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

  const existing = await store.find(provider.id, identity.subject);

  if (existing) {
    const changed = await issuerChanged(r, existing, provider, meta);

    if (changed) return changed;
    if (existing.userId === user.id)
      return ok({ kind: 'linked', provider: provider.id, returnTo: input.returnTo });

    return refused(
      r,
      'oauth_account_in_use',
      'subject_linked_elsewhere',
      meta,
      user.id,
      'oauth.link_refused',
    );
  }

  if (!(await link(r, provider, identity, user, meta, { mail: true })))
    return refused(r, 'oauth_account_in_use', 'link_conflict', meta, user.id, 'oauth.link_refused');

  return ok({ kind: 'linked', provider: provider.id, returnTo: input.returnTo });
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
    // Any falsy hash is no password, the way the core reads it.
    requireAnother: !credential.passwordHash,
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
 * null when none are kept (`tokens` off, or no account of the provider). A
 * token that does not open for its account (another row's, another field's,
 * another table's ciphertext) is refused with `oauth_failed`.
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

  const binding = { userId: user.value, provider: account.provider, subject: account.subject };
  const accessToken = await openToken(cipher, binding, 'access', account.accessToken);

  const refreshToken =
    account.refreshToken === null
      ? null
      : await openToken(cipher, binding, 'refresh', account.refreshToken);

  const readable = accessToken !== null && (account.refreshToken === null || refreshToken !== null);

  if (readable)
    return ok({ accessToken, refreshToken, accessTokenExpiresAt: account.accessTokenExpiresAt });

  r.core.logger.error('oauth: a stored provider token did not open for its account', {
    provider: account.provider,
    userId: user.value,
  });

  return refused(r, 'oauth_failed', 'token_unreadable', undefined, user.value);
}

/**
 * Revocation reasons that remove every provider link: the account recovery
 * paths, where the mailbox owner takes the account back. A link an intruder
 * added while holding the account (from a session, or by moving the account
 * to an address their provider account vouches for) must not outlive them.
 * Other reasons (a sign-out, a password change or revoke-all from a session
 * the user holds) leave the links: the user still controls the account, and a
 * passwordless user would be left with no way in.
 */
export const DROPS_PROVIDER_LINKS: ReadonlySet<string> = new Set([
  'email-reverted',
  'password-reset',
]);

/** Removes every provider link of the user, with an `oauth.unlinked` row for each. */
export async function dropLinks(r: Runtime, userId: string, reason: string): Promise<void> {
  for (const provider of await r.store.unlinkAll(userId))
    await r.core.emit({ type: 'oauth.unlinked', userId, reason, data: { provider } }, undefined);
}
