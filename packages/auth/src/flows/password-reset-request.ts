/**
 * Asking for a password reset.
 *
 * The request answers the same for every address and does none of the
 * per-account work on the response path: the lookup, the per-account mail
 * limit and the mail happen in `processPasswordReset`, on your queue or
 * detached in-process. The job carries the request's IP and user agent, so
 * the audit rows and the mail it writes name the request that asked, wherever
 * the job runs.
 *
 * `adminSendPasswordReset` is the support side: it runs the same per-account
 * work inline for one user id, so the mail, the link or code and its rules
 * are the ones a user's own request gets.
 */
import { publicUser, PURPOSE, resetAddress, type FlowSettings } from './settings';
import type { AuthCore } from '../core/auth-core';
import { DISABLED_REASON } from '../core/hooks';
import type { PasswordResetJob } from '../core/config';
import { sha256Hex } from '../crypto/hash';
import { mailMeta, type AuthMailEvent } from '../ports/mail';
import type { AuthUser } from '../ports/stores';
import { assertAdminText } from '../shared/admin-input';
import { errorClassName } from '../shared/describe-error';
import { ok, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';
import { storableText } from '../shared/text';

const DEDUPE_WINDOW_MS = 60_000;

export async function requestPasswordReset<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { email: string; captchaToken?: string; meta: RequestMeta },
): Promise<AuthResult<void>> {
  const { meta } = input;
  const captcha = await core.checkCaptcha('password-reset', input.captchaToken, meta);

  if (captcha) return captcha;

  const limited = await core.rateLimit(
    'password-reset-request',
    core.throttle.ipKey(meta.ip),
    meta,
  );

  if (limited) return limited;

  const parsed = core.parseEmail(input.email);

  if (!parsed.ok) return parsed;

  const email = parsed.value;

  // One job per address per minute, so a burst of requests sends one mail.
  const bucket = Math.floor(core.clock.now() / DEDUPE_WINDOW_MS);

  const job: PasswordResetJob = {
    email,
    ip: meta.ip,
    ...(typeof meta.userAgent === 'string' ? { userAgent: storableText(meta.userAgent) } : {}),
    dedupeKey: sha256Hex(`password-reset:${email}:${bucket}`),
  };

  if (settings.reset.enqueue) {
    await settings.reset.enqueue(job);
  } else {
    // Uncapped, like the other audit-writing work off the response path: every
    // branch of the job writes an audit row, and `maxPending` must not drop
    // it. Only the mail it hands over is a capped task, so a cap drops the
    // mail (logged with the user id), never the row.
    core.background(
      'password reset job',
      () => processPasswordReset(core, settings, job),
      undefined,
      { uncapped: true },
    );
  }

  await core.emit({ type: 'password.reset_requested' }, meta);

  return ok();
}

/** The per-account half of a reset request. Your queue worker calls it with the job. */
export async function processPasswordReset<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  job: PasswordResetJob,
): Promise<void> {
  // The request's own meta, carried on the job: the job may run on a queue
  // worker, long after and far from the request.
  const meta: RequestMeta =
    job.userAgent === undefined ? { ip: job.ip } : { ip: job.ip, userAgent: job.userAgent };

  const email = core.normalizeEmail(job.email);
  const credential = email ? await core.findCredentialByEmail(email) : null;
  const send: ResetSend = { meta, mailMeta: meta, data: {}, awaitMail: false };

  if (!credential) {
    await ignored(core, undefined, 'unknown_user', send);

    return;
  }

  await sendReset(core, settings, publicUser(credential), send);
}

export interface AdminPasswordResetInput {
  /** The account to send the reset to. The mail goes to the address it holds. */
  readonly userId: string;
  /** Who is sending it (your support user's id, or a named system actor), for the audit rows. */
  readonly actor: string;
  /** The support request's own meta: written to the audit rows, never into the mail. */
  readonly meta?: RequestMeta;
}

/**
 * What `admin.sendPasswordReset` answers: never the link, the code or the
 * token. `sent: true` once your `mailer.send` resolved for the mail.
 * `reason` says why nothing was sent: `unknown_user`, the account is
 * disabled (`disabled_account`), a `beforePasswordResetRequest` hook's
 * reason, `mail_limit` (the account's `password-reset-mail` door), or
 * `mail_failed` (the link or code was issued, and `mailer.send` threw or
 * rejected) or `mail_timeout` (it did not settle within
 * `SUPPORT_MAIL_TIMEOUT_MS`, 30 seconds).
 */
export type AdminPasswordResetOutcome =
  { readonly sent: true } | { readonly sent: false; readonly reason: string };

/**
 * Support sends the account a normal password reset, to the address the
 * account holds: the same link or code, rules and checks as a reset the user
 * asked for, the `password-reset-mail` limit and the
 * `beforePasswordResetRequest` hooks included, and applying it asks for the
 * second factor like any reset. It never sets or returns a password, and
 * never answers or throws the link, code or token. Every audit row it writes
 * carries `data.actor`; the mail carries no request meta (the support
 * request's IP is not the user's). The call waits for `mailer.send` itself,
 * not a background task, so `background.maxPending` never drops this mail;
 * a send that hangs holds the call for up to `SUPPORT_MAIL_TIMEOUT_MS`.
 */
export async function adminSendPasswordReset<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: AdminPasswordResetInput,
): Promise<AdminPasswordResetOutcome> {
  assertAdminText('admin.sendPasswordReset', 'userId', input.userId, true);
  assertAdminText('admin.sendPasswordReset', 'actor', input.actor, true);

  const { userId, actor, meta } = input;
  const send: ResetSend = { meta, mailMeta: undefined, data: { actor }, awaitMail: true };

  await core.emit({ type: 'password.reset_requested', userId, data: { actor } }, meta);

  const user = await core.users.findById(userId);

  if (!user) {
    await ignored(core, userId, 'unknown_user', send);

    return { sent: false, reason: 'unknown_user' };
  }

  const reason = await sendReset(core, settings, user, send);

  return reason === null ? { sent: true } : { sent: false, reason };
}

/** The reason a support reset answers when the mailer refused its mail. */
const MAIL_FAILED = 'mail_failed';

/** The reason a support reset answers when the mailer did not settle in time. */
const MAIL_TIMEOUT = 'mail_timeout';

/**
 * How long the support reset waits for `mailer.send` before it answers
 * `mail_timeout`: 30 seconds. A send still running then is not cancelled, so
 * its mail can still arrive, with no `password.reset_issued` row.
 */
export const SUPPORT_MAIL_TIMEOUT_MS = 30_000;

/** A reset mail, before its dedupe key. */
type ResetMail =
  | Omit<Extract<AuthMailEvent, { type: 'password-reset' }>, 'dedupeKey'>
  | Omit<Extract<AuthMailEvent, { type: 'password-reset-code' }>, 'dedupeKey'>;

/** Where a reset's rows and mail come from, and what each row adds (the actor of a support reset). */
interface ResetSend {
  /** The meta of the audit rows. */
  readonly meta: RequestMeta | undefined;
  /** The meta the mail shows, if any. */
  readonly mailMeta: RequestMeta | undefined;
  /** Added to the `data` of every row. */
  readonly data: Readonly<Record<string, string>>;
  /**
   * Wait for `mailer.send` and report a failure as `mail_failed` (the support
   * call), instead of handing the mail to a background task.
   */
  readonly awaitMail: boolean;
}

/**
 * The checks and the mail of a reset for an account found: answers null when
 * the link or code was issued and its mail handed over, or the reason it
 * sent nothing (written as `password.reset_request_ignored`).
 */
async function sendReset<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  found: U,
  send: ResetSend,
): Promise<string | null> {
  // A frozen view, id and email pinned: no hook can point the reset mail at
  // another address or account.
  const view = core.readOnlyUser(found, 'password-reset-request');

  if (!view.ok) {
    await ignored(core, undefined, view.reason, send);

    return view.reason;
  }

  const user = view.value;

  // A disabled account is sent nothing; the request was answered already,
  // the same as for any address.
  if (await core.isAccountDisabled(user.id)) {
    await ignored(core, user.id, DISABLED_REASON, send);

    return DISABLED_REASON;
  }

  for (const hook of core.hooks.beforePasswordResetRequest) {
    const refusal = await hook({ user });

    if (refusal) {
      await ignored(core, user.id, refusal.reason, send);

      return refusal.reason;
    }
  }

  const mailLimited = await core.rateLimit('password-reset-mail', user.id, send.meta);

  if (mailLimited) {
    await ignored(core, user.id, 'mail_limit', send);

    return 'mail_limit';
  }

  return settings.reset.kind === 'code'
    ? mailResetCode(core, settings, user, send)
    : mailResetLink(core, settings, user, send);
}

/** The audit row for a reset request that sends nothing; the client was answered already. */
async function ignored<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  reason: string,
  send: ResetSend,
): Promise<void> {
  await core.emit(
    {
      type: 'password.reset_request_ignored',
      ...(userId ? { userId } : {}),
      reason,
      ...(Object.keys(send.data).length > 0 ? { data: send.data } : {}),
    },
    send.meta,
  );
}

async function mailResetCode<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  user: U,
  send: ResetSend,
): Promise<string | null> {
  const { code, expiresAt } = await core.tokens.issueCode(
    PURPOSE.passwordReset,
    user.id,
    settings.reset.ttlMs,
    settings.reset.digits,
    resetAddress(user),
  );

  return handOver(core, user.id, 'code', send, {
    type: 'password-reset-code',
    to: user.email,
    userId: user.id,
    code,
    expiresAt: new Date(expiresAt),
    ...mailMeta(send.mailMeta),
  });
}

async function mailResetLink<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  user: U,
  send: ResetSend,
): Promise<string | null> {
  const url = settings.urls.resetPassword;

  if (!url) throw new Error('urls.resetPassword is required for link resets');

  const { token, expiresAt } = await core.tokens.issueLink(
    PURPOSE.passwordReset,
    user.id,
    settings.reset.ttlMs,
    resetAddress(user),
  );

  const link = resetLink(core, url, token, user.id);

  return handOver(core, user.id, 'link', send, {
    type: 'password-reset',
    to: user.email,
    userId: user.id,
    url: link,
    expiresAt: new Date(expiresAt),
    ...mailMeta(send.mailMeta),
  });
}

/**
 * Hands the reset mail over and writes its row. A user's reset writes
 * `password.reset_issued` first and hands the mail to a background task, as
 * every user-facing mail is, so the row exists before the mail can arrive.
 * The support call waits for `mailer.send` (up to `SUPPORT_MAIL_TIMEOUT_MS`)
 * and writes `password.reset_issued` once it resolved, or
 * `password.reset_request_ignored` with the reason it answers when it threw
 * or did not settle in time. Answers that reason, or null when handed over.
 */
async function handOver<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  kind: 'link' | 'code',
  send: ResetSend,
  mail: ResetMail,
): Promise<string | null> {
  if (!send.awaitMail) {
    await issued(core, userId, kind, send);
    core.mail(mail);

    return null;
  }

  const handed = await handOverInTime(core, mail);

  if (handed === TIMED_OUT) {
    await ignored(core, userId, MAIL_TIMEOUT, send);

    return MAIL_TIMEOUT;
  }

  if (!handed) {
    await ignored(core, userId, MAIL_FAILED, send);

    return MAIL_FAILED;
  }

  await issued(core, userId, kind, send);

  return null;
}

/** What `handOverInTime` answers when the mailer did not settle in time. */
const TIMED_OUT = Symbol('timed out');

/**
 * Waits for the mailer for at most `SUPPORT_MAIL_TIMEOUT_MS`: whether
 * `mailer.send` resolved, or `TIMED_OUT`.
 */
async function handOverInTime<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  mail: ResetMail,
): Promise<boolean | typeof TIMED_OUT> {
  let timer: ReturnType<typeof setTimeout> | undefined;

  const expired = new Promise<typeof TIMED_OUT>((resolve) => {
    timer = setTimeout(() => resolve(TIMED_OUT), SUPPORT_MAIL_TIMEOUT_MS);
    // A timer must not keep a finished process alive on its own; a runtime
    // whose setTimeout returns a number has no unref.
    (timer as { unref?: () => void }).unref?.();
  });

  try {
    return await Promise.race([core.handOver(mail), expired]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The link the mail carries, from your `urls.resetPassword`. When that
 * throws, the error is replaced by one that cannot carry the token (yours
 * could quote it, and it would reach the caller of the reset, a support
 * page included); the log names its class only.
 */
function resetLink<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  url: (token: string) => string,
  token: string,
  userId: string,
): string {
  let built: { readonly link: string } | null = null;

  try {
    built = { link: url(token) };
  } catch (error) {
    core.logger.error('urls.resetPassword threw; no reset mail was sent', {
      userId,
      error: errorClassName(error),
    });
  }

  // Thrown outside the catch and with no cause on purpose: the cause is the
  // error that could quote the token.
  if (built === null) throw new Error('urls.resetPassword threw; no reset mail was sent');

  return built.link;
}

/**
 * The audit row for a reset that was sent: the link or code is stored. A
 * user's reset writes it before the mail is handed over, so the row exists
 * before the mail can arrive (a mail dropped or lost after the hand-over
 * still has it); the support call writes it once the mailer took the mail.
 */
async function issued<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  kind: 'link' | 'code',
  send: ResetSend,
): Promise<void> {
  await core.emit(
    { type: 'password.reset_issued', userId, data: { kind, ...send.data } },
    send.meta,
  );
}
