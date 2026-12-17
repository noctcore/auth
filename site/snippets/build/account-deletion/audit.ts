import type { AuthEvent } from '@noctcore/auth';
import type { AppAuth } from './auth';

/** Your audit store: the sink `createAuth({ audit })` writes to. */
export interface AuditRows {
  rewriteUserId(from: string, to: string): Promise<void>;
  deleteOlderThan(cutoff: Date): Promise<void>;
}

/**
 * Pseudonymise: when `account.deleted` arrives, replace the user id on every
 * row with the keyed pseudonym the event carries. The rows still line up per
 * account for an investigation, and nobody can turn the pseudonym back into
 * the id without the server secret.
 */
export async function onAuditEvent(rows: AuditRows, event: AuthEvent): Promise<void> {
  const pseudonym = event.data?.['pseudonym'];

  if (event.type === 'account.deleted' && event.userId && typeof pseudonym === 'string')
    await rows.rewriteUserId(event.userId, pseudonym);
}

/** Find a deleted user's rows later, from the id a support ticket names. */
export const pseudonymOf = (auth: AppAuth, userId: string) => auth.accounts.auditPseudonym(userId);

/** Delete after retention: a daily job that drops every row older than the period you keep. */
export async function dropExpiredRows(rows: AuditRows, keepDays: number, now = new Date()) {
  await rows.deleteOlderThan(new Date(now.getTime() - keepDays * 24 * 60 * 60 * 1000));
}
