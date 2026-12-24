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
 * Every callback takes one frozen view of the user (`viewOf`) and uses it for
 * every hook, the link, the mail and the session.
 *
 * A link that adds a method to an account that had one mails its owner
 * (`provider-linked`). Securing the account (`dropLinks`, the
 * `secureAccount` hook) removes every link before and after its sessions are
 * revoked: always on a recovery (`email-reverted`, `password-reset`), and on
 * a password change or a sign-out everywhere for an account with a password.
 * A callback racing it re-checks after its own epoch read or write.
 *
 * A stored account remembers the provider's issuer; a sign-in after it
 * changed is refused. Kept provider tokens are sealed with the provider, the
 * subject and the field inside the plaintext, so a ciphertext moved to
 * another row, field or table does not open.
 */
import type { ProviderIdentity, ProviderTokens } from './provider';
import { actingSession, refused, type Runtime } from './runtime';
import { DISABLED_REASON, type SecuringReason } from '../../core/hooks';
import type { IssuedSession } from '../../core/plugin-context';
import { SEALED_PURPOSE } from '../../crypto/purposes';
import { mailMeta } from '../../ports/mail';
import type { StoredProviderAccount, StoredProviderTokens } from '../../ports/provider-accounts';
import type { AuthUser, StoredSession } from '../../ports/stores';
import type { SecretCipher } from '../../ports/two-factor';
import { describeError } from '../../shared/describe-error';
import { fail, ok, type AuthFailure, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { unnamedSession } from '../../shared/session-shape';
import { isStorableText } from '../../shared/text';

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

/**
 * The one frozen view of `user` a callback uses from here on: for every hook,
 * the link, the mail and the session, so no hook can point any of them at
 * another account. A user the core cannot view is refused.
 */
async function viewOf(
  r: Runtime,
  user: AuthUser,
  context: string,
  meta: RequestMeta,
): Promise<AuthResult<AuthUser>> {
  const view = r.core.readOnlyUser(user, `oauth:${context}`);

  return view.ok ? view : refused(r, view.code, view.reason, meta);
}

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
const TOKEN_PURPOSE = SEALED_PURPOSE.oauthToken;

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

/** Writes the link, with its audit row. The owner's mail is `mailLinked`, once the link stands. */
async function link(
  r: Runtime,
  provider: ProviderRef,
  identity: ProviderIdentity,
  user: AuthUser,
  meta: RequestMeta,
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

  return true;
}

/** Tells the owner a sign-in method was added to their account (`provider-linked`). */
function mailLinked(r: Runtime, provider: ProviderRef, user: AuthUser, meta: RequestMeta): void {
  r.core.mail({
    type: 'provider-linked',
    to: user.email,
    userId: user.id,
    provider: provider.id,
    at: new Date(r.core.clock.now()),
    ...mailMeta(meta),
  });
}

/** The revocation a link takeback ends the user's sessions with. */
export const LINK_RACED_REVOCATION = 'oauth-link-raced';

/**
 * Takes back a link written while the account's sessions were revoked (after
 * the checks that let the link through), and refuses. The row goes first,
 * only if it is still this subject's, then every session of the user: the
 * epoch moves after the row is gone, so a sign-in through the link that read
 * its epoch before is fenced out of the mint (or its session ends here), and
 * one that read it after finds no link.
 *
 * Not atomic: if the unlink throws, the link stays; if the revocation throws,
 * the row is gone but a session minted through it may stay. Either way the
 * callback answers `oauth_failed`, and the owner recovers with a password
 * reset, or a sign-out everywhere on an account with a password, which both
 * drop the links and end every session (Learn: Account linking).
 */
async function undoLink(
  r: Runtime,
  provider: ProviderRef,
  subject: string,
  userId: string,
  meta: RequestMeta,
): Promise<AuthFailure> {
  await r.store.unlink({ userId, provider: provider.id, subject, requireAnother: false });

  await r.core.emit(
    { type: 'oauth.unlinked', userId, reason: 'link_raced', data: { provider: provider.id } },
    meta,
  );

  await r.core.revokeAllSessions(userId, LINK_RACED_REVOCATION);

  return refused(r, 'session_expired', 'link_raced', meta, userId, 'oauth.link_refused');
}

/**
 * Takes back a link written for an account the app disabled after the
 * checks that let the link through: true when it did. A disable whose state
 * write lands after this read came after the link, which then was made
 * while the account was open, like any link the disable keeps.
 */
async function linkedWhileDisabled(
  r: Runtime,
  provider: ProviderRef,
  subject: string,
  userId: string,
  meta: RequestMeta,
): Promise<boolean> {
  if (!(await r.core.isAccountDisabled(userId))) return false;

  await r.store.unlink({ userId, provider: provider.id, subject, requireAnother: false });

  await r.core.emit(
    { type: 'oauth.unlinked', userId, reason: DISABLED_REASON, data: { provider: provider.id } },
    meta,
  );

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

/** What a dropped account keeps of its provider tokens. */
const NO_TOKENS: StoredProviderTokens = {
  accessToken: null,
  refreshToken: null,
  accessTokenExpiresAt: null,
};

/**
 * A provider sign-in of a disabled account: the answer and the audit row an
 * issue for it gets from the core (`invalid_credentials`, a wrong
 * password's), so the provider door tells no more than the core does.
 */
async function disabledSignIn(r: Runtime, userId: string, meta: RequestMeta): Promise<AuthFailure> {
  await r.core.emit(
    { type: 'login.failure', userId, reason: DISABLED_REASON, data: { via: 'oauth' } },
    meta,
  );

  return fail('invalid_credentials', DISABLED_REASON);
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

  // After the epoch, the order the core reads them in, and before anything
  // is written for the account (provider tokens, a link): a disable that
  // lands after this read moves the epoch, and the issue is fenced.
  if (await core.isAccountDisabled(user.id)) return disabledSignIn(r, user.id, meta);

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

    const found = await core.users.findById(existing.userId);

    if (!found) return refused(r, 'oauth_failed', 'user_missing', meta, existing.userId);

    const view = await viewOf(r, found, 'login', meta);

    if (!view.ok) return view;

    const user = view.value;

    // The epoch first, then the link again: a recovery drops the links before
    // it revokes, so an epoch read after its revocation sees the link gone,
    // and one read before is fenced out of the mint.
    const admitted = await admit(r, user, input, false);

    if (!admitted.ok) return admitted;

    const still = await store.find(provider.id, identity.subject);

    if (still?.userId !== user.id) return refused(r, 'oauth_failed', 'link_removed', meta, user.id);

    if (settings.cipher) {
      await store.setTokens(
        provider.id,
        identity.subject,
        await sealTokens(
          r,
          { userId: user.id, provider: provider.id, subject: identity.subject },
          identity.tokens,
        ),
      );

      // A disable that landed after the check in `admit` may have dropped
      // the tokens before this write: read the state again and drop them.
      // A disable after this read drops them itself (its hooks run after
      // its state write).
      if (await core.isAccountDisabled(user.id)) {
        await store.setTokens(provider.id, identity.subject, NO_TOKENS);

        return disabledSignIn(r, user.id, meta);
      }
    }

    return signIn(r, user, { ...input, created: false, admitted: admitted.value });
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

    const { passwordHash, ...held } = found;
    const view = await viewOf(r, held, 'auto-link', meta);

    if (!view.ok) return view;

    const user = view.value;

    if (await hasSecondFactor(r, user)) return linkRefused('second_factor_active');

    const linked = await store.listByUser(user.id);

    if (linked.some((account) => account.provider === provider.id))
      return linkRefused('provider_already_linked');

    // A refused account gains no sign-in method: the lock and the hooks run before the link.
    const admitted = await admit(r, user, input, true);

    if (!admitted.ok) return admitted;

    if (!(await link(r, provider, identity, user, meta)))
      return refused(
        r,
        'oauth_account_in_use',
        'link_conflict',
        meta,
        user.id,
        'oauth.link_refused',
      );

    // Every session of the account was revoked after the checks above (the
    // epoch moved): the link goes again. The epoch does not say why it moved,
    // so any revocation of every session (a recovery, a password change, a
    // sign-out everywhere, a new second factor) takes it back; the cost is
    // one repeated sign-in, and only for a sign-in racing that revocation.
    if ((await core.sessions.readEpoch(user.id)) !== admitted.value.epoch)
      return undoLink(r, provider, identity.subject, user.id, meta);

    // A disable whose state landed after `admit` and before its revocation
    // moved the epoch: the link goes again, and the sign-in is refused.
    if (await linkedWhileDisabled(r, provider, identity.subject, user.id, meta))
      return disabledSignIn(r, user.id, meta);

    // The owner hears of a method added to an account that had one, once the
    // link stands; an account with none yet (left by this provider's own
    // sign-up whose link failed) has no earlier owner to warn.
    if (passwordHash || linked.length > 0) mailLinked(r, provider, user, meta);

    return signIn(r, user, { ...input, created: false, admitted: admitted.value });
  }

  // A new account introduces the address: `email.domainPolicy` decides, as
  // at sign-up. An account that already holds it (above) is not a new address.
  if (!core.admitsDomain(email))
    return refused(r, 'email_domain_not_allowed', 'email_domain_denied', meta);

  if (await core.isAddressHeld(email))
    return refused(r, 'oauth_link_required', 'address_held', meta, undefined, 'oauth.link_refused');

  // A create that throws is not read back, unlike the password sign-ups
  // (core/created-with.ts): an account without a password carries nothing of
  // this sign-up's own. A passwordless account with no link at the address
  // may as well be another provider's sign-up racing this one, an app's own
  // passwordless account, or one an earlier sign-up's failed link left, and
  // linking this identity to it would join an account this sign-up did not
  // make. The throw stands: what may stay behind is an unverified account
  // without a password or a link, recovered through a password reset.
  const created = await core.users.create({ email, passwordHash: null });

  // An account appeared for the address between the lookup and here.
  if (!created)
    return refused(r, 'oauth_link_required', 'email_taken', meta, undefined, 'oauth.link_refused');

  // An account the core cannot view gets nothing more: not verified, no
  // hooks, no link. The store has no delete, so it stays, inert.
  const first = await viewOf(r, created, 'sign-up', meta);

  if (!first.ok) return first;

  // The registration is finished before the link: if the link then fails (a
  // race on the subject, a store error), what is left is an ordinary verified
  // account whose `afterRegister` hooks ran, which the mailbox owner recovers
  // through a password reset; never a half-made one.
  const verified = await markVerified(r, first.value.id, email);
  const view = await viewOf(r, { ...first.value, emailVerified: verified }, 'sign-up', meta);

  if (!view.ok) return view;

  const user = view.value;

  for (const hook of core.hooks.afterRegister) await hook({ user, meta });

  await core.emit(
    { type: 'register.created', userId: user.id, data: { provider: provider.id } },
    meta,
  );

  // A new account: there is no earlier owner to warn, so no mail.
  if (!(await link(r, provider, identity, user, meta)))
    return refused(r, 'oauth_account_in_use', 'link_conflict', meta, user.id, 'oauth.link_refused');

  if (await linkedWhileDisabled(r, provider, identity.subject, user.id, meta))
    return disabledSignIn(r, user.id, meta);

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

  const live = await actingSession(r, session, meta, { fresh: true, type: 'oauth.link_refused' });

  if (!live.ok) return live;

  const found = await core.users.findById(input.userId);

  if (!found) return refused(r, 'session_expired', 'user_missing', meta, input.userId);

  const view = await viewOf(r, found, 'link', meta);

  if (!view.ok) return view;

  const user = view.value;

  if (!user.emailVerified)
    return refused(
      r,
      'email_unverified',
      'email_not_verified',
      meta,
      user.id,
      'oauth.link_refused',
    );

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

  if (!(await link(r, provider, identity, user, meta)))
    return refused(r, 'oauth_account_in_use', 'link_conflict', meta, user.id, 'oauth.link_refused');

  // The session was checked before the write: if it ended in between, the
  // link goes again. That is any end of it, not only a securing revocation: a
  // sign-out in another tab, a cap eviction or expiry looks the same here, so
  // each of them takes the link back and signs the account out everywhere. A
  // securing that revokes after this check drops the link itself.
  if (!(await core.confirmLiveSession(live.value)))
    return undoLink(r, provider, identity.subject, user.id, meta);

  // A disable whose state landed after the check above and before its
  // revocation ended the session: the link goes again.
  if (await linkedWhileDisabled(r, provider, identity.subject, user.id, meta))
    return refused(r, 'session_expired', DISABLED_REASON, meta, user.id, 'oauth.link_refused');

  mailLinked(r, provider, user, meta);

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
  const live = await actingSession(r, input.session, meta, { fresh: true });

  if (!live.ok) return live;

  const userId = live.value.userId;

  // A provider id a database could not hold names no linked account.
  if (!isStorableText(input.provider)) return refused(r, 'forbidden', 'not_linked', meta, userId);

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
    return refused(r, 'last_sign_in_method', 'only_sign_in_method', meta, userId);

  await core.emit(
    { type: 'oauth.unlinked', userId, data: { provider: String(input.provider) } },
    meta,
  );

  return ok(undefined);
}

/**
 * The live session's user id, or a `session_expired` failure. For reading
 * the links only: it acts for a disabled account too.
 */
async function liveUser<A>(r: Runtime, session: StoredSession<A>): Promise<AuthResult<string>> {
  const unnamed = unnamedSession(session);

  if (unnamed) return refused(r, unnamed.code, unnamed.reason, undefined);

  const live = await r.core.confirmLiveSession(session);

  return live
    ? ok(live.userId)
    : refused(r, 'session_expired', 'session_not_live', undefined, session.userId);
}

/**
 * `liveUser` of an account the app has not disabled, read by
 * `requireActingSession`; the reason for a session that is not live is kept.
 */
async function liveOwner<A>(r: Runtime, session: StoredSession<A>): Promise<AuthResult<string>> {
  const unnamed = unnamedSession(session);

  if (unnamed) return refused(r, unnamed.code, unnamed.reason, undefined);

  const live = await actingSession(r, session, undefined, { fresh: false });

  if (live.ok) return ok(live.value.userId);
  if (live.reason !== 'session_not_active') return live;

  return refused(r, 'session_expired', 'session_not_live', undefined, session.userId);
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
  // A credential handed out: a session of a disabled account gets none (the
  // disable drops them, but a failed or raced step can leave some behind).
  const user = await liveOwner(r, input.session);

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
 * The `onAccountDisabled` step: forgets every provider token kept for the
 * user. The links stay, like the password: after `enable` the owner signs in
 * through the provider again, and that sign-in stores fresh tokens. Throws
 * on a store failure, which fails the `hooks` step of `disable`.
 */
export async function dropProviderTokens(r: Runtime, userId: string): Promise<void> {
  for (const account of await r.store.listByUser(userId)) {
    if (account.accessToken === null && account.refreshToken === null) continue;

    await r.store.setTokens(account.provider, account.subject, NO_TOKENS);
  }
}

/**
 * The `secureAccount` step: removes every provider link of the user, with an
 * `oauth.unlinked` row for each. A recovery (`password-reset`,
 * `email-reverted`) always does: the mailbox owner takes the account back,
 * and a link an intruder added while holding it (from a session, or by
 * moving the account to an address their provider vouches for) must not
 * outlive that. A password change or signing out everywhere does it only for
 * an account with a password, so a passwordless account keeps its way in;
 * its owner removes a link they did not make with `unlink`. Throws on a
 * store failure, which fails the flow.
 */
export async function dropLinks(r: Runtime, userId: string, reason: SecuringReason): Promise<void> {
  if (reason === 'password-change' || reason === 'revoke-all') {
    const credential = await r.core.users.findCredentialById(userId);

    // Any falsy hash is no password, the way the core reads it.
    if (!credential?.passwordHash) return;
  }

  for (const provider of await r.store.unlinkAll(userId))
    await r.core.emit({ type: 'oauth.unlinked', userId, reason, data: { provider } }, undefined);
}
