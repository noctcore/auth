// The core on Drizzle and PostgreSQL only (users, one-time tokens, sessions,
// counters and the GitHub accounts linked to a user), and the Next.js adapter
// on top of it. Server-only: the adapter refuses to be imported into a Client
// Component.
import { createAuth, type AuthUser } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { github, oauth } from '@noctcore/auth/oauth';
import {
  DrizzleCounterStore,
  DrizzleProviderAccountStore,
  DrizzleSessionStore,
  drizzleStores,
} from '@noctcore/auth-drizzle';
import { createNextAuth } from '@noctcore/auth-nextjs';
import { FRESH_AUTH_MINUTES, readConfig } from './config';
import { createDatabase, type Database } from './db';
import { createMailer } from './mailer';
import { users as usersTable } from './schema';

export interface AppUser extends AuthUser {
  readonly role: string;
}

export const config = readConfig(process.env);

// One pool per server process, however many bundles import this module (the
// proxy and the app are bundled apart, and `next dev` reloads modules). The
// pool is lazy: nothing connects until the first query. The auth and the
// adapter are cheap and built per bundle, so each runs with its own bundle's
// React and Next.js.
const shared = globalThis as typeof globalThis & { exampleDatabase?: Database };

shared.exampleDatabase ??= createDatabase(config.databaseUrl);

const { db } = shared.exampleDatabase;

// The user store on the app's own table. The map names every column the store
// reads and writes, so a table with other column names only changes here (and
// in the migration check's --user-columns).
const { users, tokens } = drizzleStores<AppUser>({
  db,
  table: usersTable,
  columns: {
    id: usersTable.id,
    email: usersTable.email,
    emailVerified: usersTable.emailVerified,
    passwordHash: usersTable.passwordHash,
    deletedAt: usersTable.deletedAt,
  },
  select: { role: usersTable.role },
  toUser: (row) => ({
    id: String(row['id']),
    email: String(row['email']),
    emailVerified: row['emailVerified'] === true,
    role: String(row['role']),
  }),
});

/** Where a GitHub sign-in may land: exact paths, or prefixes ending in `/`. */
const RETURN_TO = { allowed: ['/account'], fallback: '/account' };

// Provider accounts, keyed on GitHub's user id, never the address. The plugin
// needs a provider, so it is on only with GitHub credentials.
const githubSignIn = config.github
  ? oauth({
      store: new DrizzleProviderAccountStore({ db }),
      // The end-to-end suite points GitHub at a stand-in on localhost
      // (E2E_GITHUB_ORIGIN, refused unless APP_ENV=test by src/lib/config.ts).
      providers: [
        github(
          config.githubStandIn === null
            ? config.github
            : {
                ...config.github,
                baseUrl: config.githubStandIn,
                apiUrl: `${config.githubStandIn}/api`,
              },
        ),
      ],
      returnTo: RETURN_TO,
    })
  : null;

export const auth = createAuth({
  stores: {
    users,
    tokens,
    // Sessions and rate-limit counters in PostgreSQL too: no Redis.
    sessions: new DrizzleSessionStore({ db }),
    counters: new DrizzleCounterStore({ db }),
  },
  password: { hasher: argon2id(), breachCheck: false },
  session: {
    cookie: { secure: config.secureCookies },
    freshAuthAge: `${FRESH_AUTH_MINUTES}m`,
  },
  secret: config.authSecret,
  // A link opened on another device, or after the session ended, still
  // verifies. That is only safe because the token rides in the fragment and
  // the page verifies on a POST from a click (src/app/verify-email).
  emailVerification: { kind: 'link', linkWithoutSession: true },
  // The tokens travel in the fragment, which the browser never sends to a server or a log.
  urls: {
    verifyEmail: (token) => `${config.origin}/verify-email#${token}`,
    resetPassword: (token) => `${config.origin}/reset-password#${token}`,
  },
  mailer: createMailer(config.mailOutbox, process.env['NODE_ENV'] === 'development'),
  plugins: githubSignIn ? [githubSignIn] : [],
});

export const nextAuth = createNextAuth({
  auth,
  trustedHops: config.trustedHops,
  csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
  roles: (user) => [user.role],
});
