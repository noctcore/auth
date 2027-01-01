/**
 * The breach check at login (`password.breachCheckAtLogin`). Breach lists
 * grow after a password is set, so a password that was clean at sign-up can
 * be listed a year later. At login the plaintext is in hand, so the same
 * checker the write path uses (`password.breachCheck`) runs again.
 *
 * When it runs: only for a login that answers with a session or a
 * second-factor challenge, so a correct password no hook refused. login.ts
 * starts it as the last step, after the login's own store calls and audit
 * rows. A wrong password, an unknown address and an account the lockout or a
 * hook refuses never reach it, so the check can tell a caller nothing the
 * answer has not already told them.
 *
 * Why after the answer: the verdict cannot change the answer (a breached
 * password still signs in), so waiting for it would only add the range API's
 * latency, and on an outage its whole timeout, to every sign-in. The check
 * runs as a background task (`background.waitUntil` keeps it alive on a
 * runtime that freezes after the response) whose first step is to wait for
 * the next macrotask: even a verdict from the cache or an in-process checker
 * starts its work (the marker, the audit row, the hooks, the mail) only after
 * the code awaiting the login has run on. The task is capped like a mail, so
 * under `background.maxPending` it can be dropped (logged and counted), and
 * the sign-in is unchecked, as on an outage.
 *
 * On `breached`: the `password.breached_at_login` audit row for every such
 * login, in a task `maxPending` never drops. The `onBreachedPassword` hooks
 * (in their own uncapped task) and the `password-breached` mail run only when
 * the login sets the account's breach marker (`Throttle.breachNoticeOnce`):
 * once a year at most per stored password hash. A marker the store refuses
 * sends no mail but still runs the hooks, so the app still hears of it.
 * With `password.requireChangeOnBreach`, a `breached` verdict also requires
 * `change-password` of the account, on every such login, while the account
 * still holds the password that was checked (pending-actions.ts). The check runs
 * after the answer, so the session this login minted is confined from the
 * first request after the check has written the action.
 * On `unavailable`: logged, counted and audited by the core, like the write
 * path, and nothing else.
 */
import { requireChangeAfterBreach } from './pending-actions';
import type { AuthCore } from '../core/auth-core';
import { mailMeta } from '../ports/mail';
import type { AuthUser } from '../ports/stores';
import { describeError } from '../shared/describe-error';
import type { RequestMeta } from '../shared/meta';

export interface BreachCheckOwner {
  readonly id: string;
  readonly email: string;
  /**
   * The hash stored once the login is done (after its rehash, if it made
   * one; never null once the password verified): the marker is bound to it,
   * so a hash upgrade does not count as a new password.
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
      await nextMacrotask();

      const verdict = await core.breachVerdictAtLogin(password, owner.id, meta);

      if (verdict === 'breached') await onBreached(core, owner, password, meta);
    },
    { userId: owner.id },
  );
}

/** Resolves on a later turn of the event loop, after every pending microtask. */
function nextMacrotask(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

async function onBreached<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  owner: BreachCheckOwner,
  password: string,
  meta: RequestMeta,
): Promise<void> {
  core.auditInBackground({ type: 'password.breached_at_login', userId: owner.id }, meta);

  // On every breached login, not once a year: a `change-password` taken off
  // without a new password comes back with the next one. Never throws.
  if (core.requireChangeOnBreach)
    await requireChangeAfterBreach(core, owner.id, { hash: owner.passwordHash, password }, meta);

  const first = await firstNotice(core, owner);

  if (first === false) return;

  runHooks(core, owner, meta);

  if (first)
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

  if (hooks.length === 0) return;

  // Uncapped like the audit row: the check's own task holds a slot, so a
  // capped task here would be dropped under `maxPending: 1`. At most one per
  // account and stored hash a year, as the marker allows.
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

/**
 * Whether this login set the marker (true), found it set (false), or could
 * not write it (undefined, logged): the hooks run unless it was found set,
 * the mail only when this login set it.
 */
async function firstNotice<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  owner: BreachCheckOwner,
): Promise<boolean | undefined> {
  try {
    return await core.throttle.breachNoticeOnce(owner.id, owner.passwordHash);
  } catch (error) {
    core.logger.error('Breach notice marker failed; the mail was not sent', {
      userId: owner.id,
      error: describeError(error),
    });

    return undefined;
  }
}
