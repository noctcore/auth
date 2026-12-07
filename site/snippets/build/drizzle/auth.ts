import { isNull } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { createAuth, type Mailer } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import {
  DrizzleCounterStore,
  DrizzleSessionStore,
  drizzleStores,
} from '@noctcore/auth-drizzle';
import { users } from './schema';

// One bounded pool for everything: a connection that cannot be made in 2 s,
// or a statement that runs for 2 s, is an error, and the library fails closed
// on it. The stores name their tables unqualified: keep them on the
// connection's search_path.
export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 20,
  connectionTimeoutMillis: 2_000,
  statement_timeout: 2_000,
});

export const db = drizzle(pool);

export const stores = {
  ...drizzleStores({
    db,
    table: users,
    // An account your app closed refuses a new password, a verified mark and
    // an email change, even when it was closed after your hooks ran.
    writeWhere: isNull(users.closedAt),
  }),
  // Leave these two out and use @noctcore/auth-redis when you run Redis.
  sessions: new DrizzleSessionStore({ db }),
  counters: new DrizzleCounterStore({ db }),
};

export function buildAuth(mailer: Mailer) {
  return createAuth({
    stores,
    password: { hasher: argon2id() },
    secret: process.env.AUTH_SECRET ?? '',
    urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
    mailer,
  });
}
