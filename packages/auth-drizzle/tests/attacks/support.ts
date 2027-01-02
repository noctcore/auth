// Shared pieces of the Drizzle store attack tests: an app on the Drizzle user
// and token stores (sessions and counters in memory, so a test sees only the
// store under attack), with its reset queue drained by hand.
import { eq, sql } from 'drizzle-orm';
import { createAuth, type PasswordResetJob } from '@noctcore/auth';
import { memoryStores, plainHasher, recordingMailer, uniqueId } from '@noctcore/auth/testing';
import { DrizzleTokenStore, DrizzleUserStore, type AuthDrizzleDatabase } from '../../src';
import { users } from '../support/schema';

export { databaseUrl, DRIVERS, nodePostgres, postgresJs, rowsOf } from '../support/database';
export { users } from '../support/schema';

export const PASSWORD = 'correct horse battery staple';
export const NEW_PASSWORD = 'a different long passphrase';
export const meta = { ip: '203.0.113.7' };

export const newEmail = () => `${uniqueId('victim')}@example.com`;

/** An app on the Drizzle user and token stores of `db`. */
export function drizzleApp(db: AuthDrizzleDatabase, options: { hasherVersion?: number } = {}) {
  const memory = memoryStores();
  const mailer = recordingMailer();
  const jobs: PasswordResetJob[] = [];
  const userStore = new DrizzleUserStore({ db, table: users });
  const tokenStore = new DrizzleTokenStore({ db });

  const auth = createAuth({
    allowTestHelpers: true,
    stores: {
      users: userStore,
      tokens: tokenStore,
      sessions: memory.sessions,
      counters: memory.counters,
    },
    password: { hasher: plainHasher(options.hasherVersion), breachCheck: false },
    secret: 'drizzle-attack-secret-at-least-32-bytes-long',
    urls: { resetPassword: (token) => `https://app.example/reset#${token}` },
    mailer,
    passwordReset: { enqueue: async (job) => void jobs.push(job) },
  });

  /** Asks for a reset link for `email`, runs the queued job, and returns the link's token ('' when none was sent). */
  async function resetLink(email: string): Promise<string> {
    const before = mailer.sent.length;

    await auth.requestPasswordReset({ email, meta });

    while (jobs.length) await auth.jobs.processPasswordReset(jobs.shift() as PasswordResetJob);

    const sent = mailer.last('password-reset');

    if (!sent || mailer.sent.indexOf(sent) < before) return '';

    return sent.url.split('#')[1] ?? '';
  }

  return { auth, mailer, memory, userStore, tokenStore, resetLink };
}

/** Soft-deletes a user the way an app would: a timestamp in `deleted_at`. */
export async function softDelete(db: AuthDrizzleDatabase, id: string): Promise<void> {
  await db
    .update(users)
    .set({ deletedAt: sql`now()` })
    .where(eq(users.id, id));
}
