/**
 * Registration with a uniform answer: a new address and a taken one get the
 * same response after the same work, and the owner of a taken address gets an
 * "account exists" mail instead of a verification mail. Apps that would rather
 * say "this email is in use" opt in with `registration.revealExisting`.
 *
 * The password is checked and hashed BEFORE the address is looked up, so the
 * expensive step happens on both paths. The answer then waits on one insert,
 * which succeeds for a new address and fails or is skipped for a taken one.
 * Everything after it that differs between the paths runs off the response
 * path through `background`: the owner lookup, the "account exists" mail and
 * the `register.existing` event for a taken address; the `register.created`
 * event, the verification token and its mail for a new one. On real stores
 * the two sequences cost different times (a read against a write), so
 * awaiting them showed in the answer. A failure there is logged, not answered.
 *
 * What still differs on the response path, and so can show in the response
 * time: the insert itself (a stored row against a failed or skipped one), and
 * only a new address runs the `afterRegister` hooks (awaited, so keep them fast
 * and queue slow work) and, with `autoLogin`, issues a session. `autoLogin`
 * requires `revealExisting`, whose answer already names a taken address.
 *
 * An address held for its old owner while an email change away from it can
 * still be reverted (email-reservation.ts) counts as taken: the same answer,
 * the same mail (to the address, for its owner) and the same number of store
 * round trips on the response path, a read of the holder in the insert's
 * place. Not the same timing: a read costs less than an insert. Otherwise
 * whoever made the change could register the old address and leave the
 * revert nowhere to go back to. Every path looks for a hold first, before the
 * insert, so a race between that check and the insert can still slip
 * through. Sign-up through an invitation applies the same rule
 * (`heldAccount`); paths of the app that create users must ask
 * `auth.isAddressHeld` themselves.
 *
 * An insert that throws may still have committed (the connection dropped
 * after the commit). The address is read again, and the account this
 * sign-up wrote (it holds this sign-up's password hash) goes on as a new
 * address does: the hooks, the `register.created` event and the verification
 * mail. Otherwise the store's error is thrown as before. Only that error path
 * gains the reads; a taken address's insert answers null (the port never
 * throws a unique violation), so the paths a caller can compare do the same
 * work as before.
 */
import { heldAccount } from './email-reservation';
import { mailVerification } from './email-verification';
import type { FlowSettings } from './settings';
import type { AuthCore } from '../core/auth-core';
import { createdWith } from '../core/created-with';
import type { IssuedSession } from '../core/plugin-context';
import type { AuthUser } from '../ports/stores';
import type { NormalizedEmail } from '../shared/email';
import { fail, ok, type AuthFailure, type AuthResult } from '../shared/errors';
import { readableId } from '../shared/frozen';
import { mailMeta } from '../ports/mail';
import type { RequestMeta } from '../shared/meta';
import { accountKey } from '../throttle/counter-keys';

export interface RegisterInput {
  readonly email: string;
  readonly password: string;
  readonly captchaToken?: string;
  readonly meta: RequestMeta;
}

export interface RegisterOutcome<A> {
  /** Set only with `autoLogin` (which requires `revealExisting`). */
  readonly session: IssuedSession<A> | null;
}

export async function register<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: RegisterInput,
): Promise<AuthResult<RegisterOutcome<A>>> {
  const { meta } = input;
  const captcha = await core.checkCaptcha('register', input.captchaToken, meta);

  if (captcha) return refused(core, captcha, meta);

  const ipKey = core.throttle.ipKey(meta.ip);

  const limited =
    (await core.rateLimit('register', ipKey, meta)) ??
    // The client IP's sign-ups over a long window, every attempt counted.
    (await core.rateLimit('register-daily', ipKey, meta));

  if (limited) return limited;

  // The domain policy too, before any lookup: a denied domain answers the
  // same whether or not the address has an account.
  const parsed = core.parseNewEmail(input.email);

  if (!parsed.ok) return refused(core, parsed, meta);

  const email = parsed.value;

  const hashed = await core.hashNewPassword(input.password, meta);

  if (!hashed.ok) return refused(core, hashed, meta);

  // Read where a free or taken address does its insert (one round trip each).
  const held = await heldAccount(core, email);
  const user = held ? null : await createAccount(core, email, hashed.value);

  // A permanent lock the address took while it had no account does not pass
  // to its new owner. Run for a taken address too, so both do the same work.
  await core.throttle.addressSignedUp(accountKey(email));

  if (!user) {
    if (settings.revealExisting) {
      const existing = (await core.findCredentialByEmail(email)) ?? held;

      await core.emit(
        {
          type: 'register.refused',
          ...(existing ? { userId: existing.id } : {}),
          reason: 'email_taken',
        },
        meta,
      );

      return fail('email_in_use', 'email_taken');
    }

    // Everything after the insert that differs from a new address runs off
    // the response path, like the new address's verification below.
    // The lookup feeds the audit row, so it runs outside `maxPending` with
    // it; only the mail it starts can be dropped under the cap.
    core.background(
      'existing address notice',
      async () => {
        const existing = (await core.findCredentialByEmail(email)) ?? held;

        if (existing)
          core.mail({
            type: 'account-exists',
            to: existing.email,
            userId: existing.id,
            ...mailMeta(meta),
          });

        await core.emit(
          { type: 'register.existing', ...(existing ? { userId: existing.id } : {}) },
          meta,
        );
      },
      undefined,
      { uncapped: true },
    );

    return ok({ session: null });
  }

  // A frozen view, id and email pinned: no hook can point the verification
  // mail or the session at another address or account.
  const view = core.readOnlyUser(user, 'register');

  if (!view.ok) {
    // The store has written the account and handed back an object the core
    // cannot read (an own getter that throws, say). The port has no delete,
    // so the account stays, inert: its sign-in is refused the same way until
    // the store is fixed. Nothing else runs for it.
    const userId = readableId(user);

    core.logger.error('A sign-up created an account the hooks cannot be handed; it stopped there', {
      reason: view.reason,
      ...(userId === undefined ? {} : { userId }),
    });

    return refused(core, view, meta, userId);
  }

  for (const hook of core.hooks.afterRegister) await hook({ user: view.value, meta });

  // The audit row and the mail are separate tasks: a slow or hung audit sink
  // cannot hold back the mail, and `maxPending` can drop the mail but never
  // the audit row.
  const created = view.value;

  core.auditInBackground({ type: 'register.created', userId: created.id }, meta);

  mailVerification(core, settings, created, meta);

  if (!settings.autoLogin) return ok({ session: null });

  const issued = await core.issueSession(created, { via: 'register', meta });

  return issued.ok ? ok({ session: issued.value }) : issued;
}

async function refused<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  failure: AuthFailure,
  meta: RequestMeta,
  userId?: string,
): Promise<AuthFailure> {
  await core.emit(
    {
      type: 'register.refused',
      ...(userId === undefined ? {} : { userId }),
      reason: failure.reason,
    },
    meta,
  );

  return failure;
}

/** The insert; one that throws is read back (`createdWith`) and its error thrown unless it wrote the account. */
async function createAccount<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  email: NormalizedEmail,
  passwordHash: string,
): Promise<U | null> {
  try {
    return await core.users.create({ email, passwordHash });
  } catch (error) {
    const written = await createdWith(core, email, passwordHash);

    if (!written) throw error;

    return written;
  }
}
