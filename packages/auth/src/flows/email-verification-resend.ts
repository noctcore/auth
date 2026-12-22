/**
 * Asking for a new verification mail with no session: a visitor who just
 * registered, or whose link expired, gives the address.
 *
 * Anyone can ask for any address, so the answer never says what the address
 * is. The request does the same work and answers the same for an unknown, a
 * verified, a disabled and an unverified account; the per-address limit, the
 * lookup and the mail run off the response path. That limit is spent before
 * the lookup and keyed on the address, and a spent one is not answered, so it
 * tells nobody that someone else asked for the address.
 */
import { sendVerification } from './email-verification';
import { publicUser, type FlowSettings } from './settings';
import type { AuthCore } from '../core/auth-core';
import { DISABLED_REASON } from '../core/hooks';
import type { AuthUser } from '../ports/stores';
import type { NormalizedEmail } from '../shared/email';
import { ok, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';
import { accountKey } from '../throttle/counter-keys';

export async function resendEmailVerification<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { email: string; captchaToken?: string; meta: RequestMeta },
): Promise<AuthResult<void>> {
  const { meta } = input;
  const captcha = await core.checkCaptcha('email-verification', input.captchaToken, meta);

  if (captcha) return captcha;

  const limited = await core.rateLimit(
    'email-verification-resend',
    core.throttle.ipKey(meta.ip),
    meta,
  );

  if (limited) return limited;

  const parsed = core.parseEmail(input.email);

  if (!parsed.ok) return parsed;

  // Uncapped: a request that mails nothing writes an audit row, which
  // `maxPending` must not drop. The mail is a capped task of its own.
  core.background(
    'verification resend',
    () => resendTo(core, settings, parsed.value, meta),
    undefined,
    { uncapped: true },
  );

  await core.emit({ type: 'email.verification_requested' }, meta);

  return ok();
}

/** The per-account half: mails an unverified account, and writes why any other address got nothing. */
async function resendTo<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  email: NormalizedEmail,
  meta: RequestMeta,
): Promise<void> {
  const ignored = (reason: string, userId?: string) =>
    core.emit(
      { type: 'email.verification_request_ignored', ...(userId ? { userId } : {}), reason },
      meta,
    );

  const limited = await core.rateLimit('email-verification-address', accountKey(email), meta);

  if (limited) return ignored('mail_limit');

  const credential = await core.findCredentialByEmail(email);

  if (!credential) return ignored('unknown_user');

  // A frozen view, id and email pinned, so the code or link and its mail name one address.
  const view = core.readOnlyUser(publicUser(credential), 'email-verification-resend');

  if (!view.ok) return ignored(view.reason);

  const user = view.value;

  if (await core.isAccountDisabled(user.id)) return ignored(DISABLED_REASON, user.id);
  if (user.emailVerified) return ignored('already_verified', user.id);

  // One capped task for the new code or link and its mail, as at sign-up:
  // dropped, it replaces nothing, so the one mailed before keeps working.
  core.background('verification mail', () => sendVerification(core, settings, user, meta, true), {
    userId: user.id,
  });
}
