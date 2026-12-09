import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { createAuth } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { DrizzleCounterStore, DrizzleSessionStore, drizzleStores } from '@noctcore/auth-drizzle';
import { users as usersTable } from './schema';

const secret = process.env.AUTH_SECRET;

if (!secret) throw new Error('Set AUTH_SECRET to 32 random bytes or more');

// One bounded pool: a connection that cannot be made in 2 s, or a statement
// that runs for 2 s, is an error, and the library fails closed on it.
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 20,
  connectionTimeoutMillis: 2_000,
  statement_timeout: 2_000,
});

const db = drizzle(pool);

// Users and one-time tokens, then sessions and counters, all in PostgreSQL.
export const { users, tokens } = drizzleStores({ db, table: usersTable });

export const auth = createAuth({
  stores: {
    users,
    tokens,
    sessions: new DrizzleSessionStore({ db }),
    counters: new DrizzleCounterStore({ db }),
  },
  password: { hasher: argon2id() },
  secret,
  // On unless SECURE_COOKIES is exactly 'false'. The __Host- session cookie needs
  // HTTPS, so only local plain-HTTP development sets it.
  session: { cookie: { secure: process.env.SECURE_COOKIES !== 'false' } },
  // Password reset is a link by default, so the flow needs to know where it points.
  urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
  // Mail events go to your own templates and queue. Printing them is enough to start.
  mailer: {
    async send(event) {
      process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);
    },
  },
});

export type AppAuth = typeof auth;
