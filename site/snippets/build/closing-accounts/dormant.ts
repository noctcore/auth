import { AccountStepError } from '@noctcore/auth';
import type { AppAuth } from './auth';
import { prisma } from '../node-server/db';

const DAY_MS = 24 * 60 * 60 * 1000;
const DORMANT_AFTER_MS = 365 * DAY_MS;
const NOTICE_MS = 30 * DAY_MS;

/** Your own mail, not one of the library's events. */
type SendNotice = (user: { id: string; email: string }, closesAt: Date) => Promise<void>;

/**
 * A scheduled job in two steps: a notice to accounts nobody has used for a
 * year, then, a month later, the disable for those still unused. Your app
 * keeps `lastSeenAt` itself and clears `dormantNoticeAt` when the user comes
 * back. An account whose steps failed is returned for the next run.
 */
export async function closeDormantAccounts(
  auth: AppAuth,
  sendNotice: SendNotice,
  now = new Date(),
): Promise<string[]> {
  const idleSince = new Date(now.getTime() - DORMANT_AFTER_MS);

  const toNotify = await prisma.user.findMany({
    where: {
      lastSeenAt: { lt: idleSince },
      dormantNoticeAt: null,
      deletedAt: null,
      disabledAt: null,
    },
    select: { id: true, email: true },
    take: 500,
  });

  for (const user of toNotify) {
    await sendNotice(user, new Date(now.getTime() + NOTICE_MS));
    await prisma.user.update({ where: { id: user.id }, data: { dormantNoticeAt: now } });
  }

  const toClose = await prisma.user.findMany({
    where: {
      lastSeenAt: { lt: idleSince },
      dormantNoticeAt: { lt: new Date(now.getTime() - NOTICE_MS) },
      deletedAt: null,
      disabledAt: null,
    },
    select: { id: true },
    take: 500,
  });

  const unfinished: string[] = [];

  for (const { id } of toClose) {
    try {
      await auth.accounts.disable({ userId: id, reason: 'dormant', actor: 'dormant-job' });
    } catch (error) {
      if (!(error instanceof AccountStepError)) throw error;

      // Disabled already, so the query above skips it: repeat the call later.
      unfinished.push(id);
    }
  }

  return unfinished;
}
