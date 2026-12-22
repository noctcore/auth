// Helpers for the email change tests: a signed-in user, a request, the code
// mailed to the new address, and the revert link mailed to the old one.
import { meta, settled, type setup } from './setup';
import type { StoredSession } from '../../src/ports/stores';
import type { NormalizedEmail } from '../../src/shared/email';
import type { RecordingMailer } from '../../src/testing';

type Session = StoredSession<Record<string, never>>;

type Env = {
  auth: Pick<ReturnType<typeof setup>['auth'], 'requestEmailChange' | 'confirmEmailChangeCode'>;
  mailer: RecordingMailer;
  stores: {
    users: Pick<ReturnType<typeof setup>['stores']['users'], 'findById' | 'markEmailVerified'>;
  };
};

/**
 * Marks the address the account has now as verified, as its owner would have:
 * only a verified old address gets a revert link and a hold (A220).
 */
export async function verifyAddress(env: Pick<Env, 'stores'>, userId: string): Promise<void> {
  const user = await env.stores.users.findById(userId);

  if (user) await env.stores.users.markEmailVerified(userId, user.email as NormalizedEmail);
}

export const tokenOf = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

/** Requests a change to `newEmail` and returns the code mailed to it. The old address is verified first. */
export async function requestCode(
  env: Env,
  session: Session,
  newEmail: string,
  { verified = true }: { verified?: boolean } = {},
): Promise<string> {
  if (verified) await verifyAddress(env, session.userId);

  const requested = await env.auth.requestEmailChange({ session, newEmail, meta: meta() });

  if (!requested.ok) throw new Error(`request failed: ${requested.reason ?? ''}`);

  // The code is stored and mailed off the response path.
  await settled();

  return env.mailer.last('email-change-confirm')?.code ?? '';
}

/** Requests and confirms a change; returns the re-issued session and the revert token. */
export async function changed(
  env: Env,
  session: Session,
  newEmail: string,
  options: { verified?: boolean } = {},
): Promise<{ session: Session; revert: string }> {
  const code = await requestCode(env, session, newEmail, options);
  const confirmed = await env.auth.confirmEmailChangeCode({ session, code, meta: meta() });

  if (!confirmed.ok) throw new Error(`confirm failed: ${confirmed.reason}`);

  return {
    session: confirmed.value.session.session,
    revert: tokenOf(env.mailer.last('email-changed')?.revertUrl),
  };
}
