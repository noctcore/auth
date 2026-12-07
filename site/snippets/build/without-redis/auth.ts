import { PrismaPg } from '@prisma/adapter-pg';
import { createAuth, type Mailer } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { PrismaCounterStore, PrismaSessionStore, prismaStores } from '@noctcore/auth-prisma';
import { PrismaClient } from './generated/prisma/client';

// One client for everything. Bounded, so an outage fails a request in
// seconds instead of holding it: a connection that cannot be made in 2 s,
// or a statement that runs for 2 s, is an error, and the library fails
// closed on it. The raw statements of the session and counter stores name
// the tables unqualified: keep them in `public`, or set `search_path`.
export const prisma = new PrismaClient({
  adapter: new PrismaPg({
    connectionString: process.env.DATABASE_URL,
    max: 20,
    connectionTimeoutMillis: 2_000,
    statement_timeout: 2_000,
    // options: '-c search_path=auth',
  }),
});

export const stores = {
  ...prismaStores({ delegate: prisma.user, tokenDelegate: prisma.authToken }),
  sessions: new PrismaSessionStore({ client: prisma }),
  counters: new PrismaCounterStore({ client: prisma }),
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
