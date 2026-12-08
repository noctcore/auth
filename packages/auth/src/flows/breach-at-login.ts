/**
 * The breach check at login (`password.breachCheckAtLogin`). Breach lists
 * grow after a password is set, so a password that was clean at sign-up can
 * be listed a year later. At login the plaintext is in hand, so the same
 * checker the write path uses (`password.breachCheck`) runs again.
 *
 * When it runs: only once the password proved correct and no hook refused the
 * account (login.ts calls this where the correct password is credited, before
 * a second-factor challenge or the session). A wrong password, an unknown
 * address, a locked account and a refused one never reach it, so the check
 * can tell a caller nothing the answer has not already told them.
 *
 * Why off the response path: the verdict cannot change the answer (a breached
 * password still signs in), so waiting for it would only add the range API's
 * latency, and on an outage its whole timeout, to every sign-in. The check
 * runs as a background task (`background.waitUntil` keeps it alive on a
 * runtime that freezes after the response); it is capped like a mail, so
 * under `background.maxPending` it can be dropped (logged and counted), and
 * the sign-in is unchecked, as on an outage.
 *
 * On `breached`: the `password.breached_at_login` audit row and the
 * `onBreachedPassword` hooks, for every such login, each in a task
 * `maxPending` never drops, and the `password-breached` mail to the owner
 * once a year at most per stored password hash (`Throttle.breachNoticeOnce`).
 * On `unavailable`: logged, counted and audited by the core, like the write
 * path, and nothing else.
 */
import type { AuthCore } from '../core/auth-core';
import { mailMeta } from '../ports/mail';
import type { AuthUser } from '../ports/stores';
import { describeError } from '../shared/describe-error';
import type { RequestMeta } from '../shared/meta';

export interface BreachCheckOwner {
  readonly id: string;
  readonly email: string;
  /**
   * The stored hash the password verified against (never null once it did):
   * the mail's dedupe marker is bound to it.
   */
  readonly passwordHash: string | null;
}

/** Starts the check off the response path, when the option is on; returns at once. */
export function checkBreachAtLogin<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  owner: BreachCheckOwner,
  password: string,
  meta: RequestMeta,
): void {
  if (!core.breachCheckAtLogin) return;

  core.background(
    'breach check at login',
    async () => {
      const verdict = await core.breachVerdictAtLogin(password, owner.id, meta);

      if (verdict === 'breached') await onBreached(core, owner, meta);
    },
    { userId: owner.id },
  );
}

async function onBreached<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  owner: BreachCheckOwner,
  meta: RequestMeta,
): Promise<void> {
  core.auditInBackground({ type: 'password.breached_at_login', userId: owner.id }, meta);
  runHooks(core, owner, meta);

  if (await firstNotice(core, owner))
    await core.deliver({
      type: 'password-breached',
      to: owner.email,
      userId: owner.id,
      ...mailMeta(meta),
    });
}

/** The `onBreachedPassword` hooks in their own task, so a hung hook cannot hold the mail back. */
function runHooks<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  owner: BreachCheckOwner,
  meta: RequestMeta,
): void {
  const hooks = core.hooks.onBreachedPassword;

  // Uncapped like the audit row: the check's own task holds a slot, so a
  // capped task here would be dropped under `maxPending: 1`.
  core.background(
    'onBreachedPassword hooks',
    async () => {
      for (const hook of hooks) {
        try {
          await hook({ userId: owner.id, email: owner.email, meta });
        } catch (error) {
          core.logger.error('onBreachedPassword hook failed', {
            userId: owner.id,
            error: describeError(error),
          });
        }
      }
    },
    { userId: owner.id },
    { uncapped: true },
  );
}

/** Whether this login sends the mail; a marker the store refuses sends none (logged). */
async function firstNotice<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  owner: BreachCheckOwner,
): Promise<boolean> {
  try {
    return await core.throttle.breachNoticeOnce(owner.id, owner.passwordHash);
  } catch (error) {
    core.logger.error('Breach notice marker failed; the mail was not sent', {
      userId: owner.id,
      error: describeError(error),
    });

    return false;
  }
}
