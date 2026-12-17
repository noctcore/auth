import { AccountStepError, type AccountDeletionJob } from '@noctcore/auth';
import type { AppAuth } from './auth';

/** What the queue does with the job: finish it, run it again later, or hand it to a person. */
type Outcome = 'done' | { readonly retryAt: Date } | { readonly support: string };

/** The worker for `account-deletion` jobs. Safe to run twice for one job. */
export async function runAccountDeletion(auth: AppAuth, job: AccountDeletionJob): Promise<Outcome> {
  try {
    const processed = await auth.jobs.processAccountDeletion(job);

    switch (processed.result) {
      case 'deleted':
      case 'missing':
      case 'not_pending':
        // Erased, or the owner kept the account, or support dealt with it.
        return 'done';
      case 'not_due':
        return { retryAt: new Date(processed.deleteAt) };
      case 'last_admin':
        // The account became the last admin of a scope during the period.
        // It stays closed; support decides and calls `accounts.delete`.
        return { support: `last admin of ${processed.scopes.join(', ')}` };
    }
  } catch (error) {
    // A store failed between two steps: the account is closed and signed
    // out. Run the job again; the erasure picks up where it stopped.
    if (error instanceof AccountStepError) return { retryAt: new Date(Date.now() + 60_000) };

    throw error;
  }
}
