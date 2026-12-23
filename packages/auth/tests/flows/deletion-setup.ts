// Shared setup for the account deletion tests: an app with a grace period of
// 7 days that records the jobs it schedules, and a reader for the cancel
// link's token in the mail.
import type { AccountDeletionJob } from '../../src';
import { setup } from './setup';

export const tokenIn = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

/** The config of a grace period of 7 days, pushing each job it schedules onto `jobs`. */
export function graceConfig(jobs: AccountDeletionJob[]) {
  return {
    accounts: {
      deletion: {
        gracePeriod: '7d',
        schedule: async (job: AccountDeletionJob) => {
          jobs.push(job);
        },
      },
    },
    urls: {
      resetPassword: (token: string) => `https://app.example/reset#${token}`,
      verifyEmail: (token: string) => `https://app.example/verify#${token}`,
      confirmEmailChange: (token: string) => `https://app.example/email/confirm#${token}`,
      revertEmailChange: (token: string) => `https://app.example/email/revert#${token}`,
      cancelAccountDeletion: (token: string) => `https://app.example/account/keep#${token}`,
    },
  } satisfies Parameters<typeof setup>[0];
}

/** An app with a grace period of 7 days, recording the jobs it schedules. */
export function graceApp(overrides: Parameters<typeof setup>[0] = {}) {
  const jobs: AccountDeletionJob[] = [];
  const t = setup({ ...graceConfig(jobs), ...overrides });

  return { ...t, jobs };
}

export type GraceApp = ReturnType<typeof graceApp>;

/** The token of the last cancel link mailed. */
export const cancelToken = (t: Pick<GraceApp, 'mailer'>) =>
  tokenIn(
    (t.mailer.last('account-deletion-requested') as { cancelUrl?: string } | undefined)?.cancelUrl,
  );
