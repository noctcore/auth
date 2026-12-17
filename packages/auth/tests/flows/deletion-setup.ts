// Shared setup for the account deletion tests: an app with a grace period of
// 7 days that records the jobs it schedules, and a reader for the cancel
// link's token in the mail.
import type { AccountDeletionJob } from '../../src';
import { setup } from './setup';

export const tokenIn = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

/** An app with a grace period of 7 days, recording the jobs it schedules. */
export function graceApp(overrides: Parameters<typeof setup>[0] = {}) {
  const jobs: AccountDeletionJob[] = [];

  const t = setup({
    accounts: {
      deletion: {
        gracePeriod: '7d',
        schedule: async (job) => {
          jobs.push(job);
        },
      },
    },
    urls: {
      resetPassword: (token) => `https://app.example/reset#${token}`,
      verifyEmail: (token) => `https://app.example/verify#${token}`,
      confirmEmailChange: (token) => `https://app.example/email/confirm#${token}`,
      revertEmailChange: (token) => `https://app.example/email/revert#${token}`,
      cancelAccountDeletion: (token) => `https://app.example/account/keep#${token}`,
    },
    ...overrides,
  });

  return { ...t, jobs };
}

export type GraceApp = ReturnType<typeof graceApp>;

/** The token of the last cancel link mailed. */
export const cancelToken = (t: GraceApp) =>
  tokenIn(
    (t.mailer.last('account-deletion-requested') as { cancelUrl?: string } | undefined)?.cancelUrl,
  );
