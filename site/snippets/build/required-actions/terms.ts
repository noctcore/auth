import type { RequestMeta } from '@noctcore/auth';
import type { AppAuth } from './auth';

/** The version of your terms a user must have accepted. */
export const TERMS_VERSION = '2027-01';

/** Where your app records who accepted which version: your own table. */
export interface TermsRecords {
  recordAcceptance(userId: string, version: string): Promise<void>;
}

/**
 * A job you run when you publish a new version: every account owes it, and
 * each session is confined from its next request. Nobody is signed out.
 */
export async function requireNewTerms(
  auth: AppAuth,
  userIds: readonly string[],
  meta: RequestMeta,
): Promise<void> {
  for (const userId of userIds)
    await auth.accounts.requireAction({ userId, action: 'accept-terms', actor: 'terms-job', meta });
}

/**
 * The route the terms page posts to, marked for `accept-terms`. It clears
 * the action from what your server recorded, never from a flag the client
 * sent.
 */
export async function acceptTerms(
  auth: AppAuth,
  records: TermsRecords,
  userId: string,
  meta: RequestMeta,
): Promise<void> {
  await records.recordAcceptance(userId, TERMS_VERSION);
  await auth.accounts.clearAction({ userId, action: 'accept-terms', actor: userId, meta });
}
