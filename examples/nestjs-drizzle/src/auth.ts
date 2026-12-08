// The core, on Drizzle and PostgreSQL only: users, one-time tokens, sessions,
// counters and the GitHub accounts linked to a user all live in one database.
import { createAuth, type AuthUser, type Mailer } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { github, oauth } from '@noctcore/auth/oauth';
import {
  type AuthDrizzleDatabase,
  DrizzleCounterStore,
  DrizzleProviderAccountStore,
  DrizzleSessionStore,
  drizzleStores,
} from '@noctcore/auth-drizzle';
import type { AppConfig } from './config';
import { users as usersTable } from './schema';

export interface AppUser extends AuthUser {
  readonly role: string;
}

/** Where a provider sign-in may land: exact paths, or prefixes ending in `/`. */
const RETURN_TO = { allowed: ['/app/', '/settings'], fallback: '/app/' };

export function buildAuth(
  config: AppConfig,
  db: AuthDrizzleDatabase,
  mailer: Mailer,
  oauthFetch: typeof fetch,
) {
  // The user store on the app's own table. The map names every column the
  // store reads and writes, so a table with other column names only changes
  // here (and in the migration check's --user-columns).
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

  // Provider accounts, keyed on GitHub's user id, never the address. The
  // plugin needs a provider, so it is on only with GitHub credentials.
  const githubSignIn = config.github
    ? oauth({
        store: new DrizzleProviderAccountStore({ db }),
        providers: [github(config.github)],
        returnTo: RETURN_TO,
        http: { fetch: oauthFetch },
      })
    : null;

  return createAuth({
    stores: {
      users,
      tokens,
      sessions: new DrizzleSessionStore({ db }),
      counters: new DrizzleCounterStore({ db }),
    },
    password: { hasher: argon2id(), breachCheck: false },
    session: { cookie: { secure: config.secureCookies } },
    secret: config.authSecret,
    urls: { resetPassword: (token) => `${config.origin}/reset-password#${token}` },
    mailer,
    plugins: githubSignIn ? [githubSignIn] : [],
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;

type OAuthFlows = ReturnType<NonNullable<ReturnType<typeof oauth>['flows']>>;

/** The OAuth flows, or null when GitHub sign-in is off (no plugin, so no `auth.oauth`). */
export function oauthFlows(auth: AppAuth): OAuthFlows | null {
  return (auth as Partial<Record<'oauth', OAuthFlows>>).oauth ?? null;
}
