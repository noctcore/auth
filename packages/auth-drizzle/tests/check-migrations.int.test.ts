// The migration check against a real PostgreSQL, for the forms where what
// PostgreSQL does decides the rule: each refused case does on the server what
// the check says it would, and each allowed form runs on the library's tables
// and leaves the stores working. Everything runs in a schema of its own.
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { checkMigrationSql, DrizzleSessionStore, DrizzleTokenStore } from '../src';
import { databaseUrl, nodePostgres } from './support/database';
import { MIGRATION_UP } from './support/global-setup';

const SCHEMA = 'auth_drizzle_check';

const USERS = `CREATE TABLE users (
  id text PRIMARY KEY, email text NOT NULL UNIQUE, email_verified boolean NOT NULL DEFAULT false,
  password_hash text, deleted_at timestamptz);
CREATE TABLE posts (id text PRIMARY KEY, author_id text NOT NULL REFERENCES users (id));`;

const user = {
  userTable: {
    name: 'users',
    columns: ['id', 'email', 'email_verified', 'password_hash', 'deleted_at'],
  },
};

const problems = (text: string) => checkMigrationSql(text, user).map((p) => p.reason);

/**
 * Runs SQL text the way a migration tool does (node-postgres's simple query
 * protocol), in the test schema, with settings of its own; returns the rows
 * of the last statement.
 */
async function apply(text: string, settings = ''): Promise<Record<string, unknown>[]> {
  const client = new Client({
    connectionString: databaseUrl ?? '',
    options: `-c search_path=${SCHEMA} ${settings}`.trim(),
  });

  await client.connect();

  try {
    const result: unknown = await client.query(text);
    const last: unknown = Array.isArray(result) ? (result as unknown[]).at(-1) : result;

    return (last as { rows: Record<string, unknown>[] }).rows;
  } finally {
    await client.end();
  }
}

const count = async (table: string) =>
  Number((await apply(`SELECT count(*) AS n FROM ${table}`))[0]?.['n']);

/** One live session row of `userId`. */
const sessionRow = (id: string, userId: string) => `INSERT INTO auth_session
  (id, user_id, epoch, created_at, authenticated_at, last_active_at, expires_at, idle_timeout_ms,
   remember_me, persistent_cookie, ip, user_agent, valid_until)
  VALUES ('${id}', '${userId}', 0, 1, 1, 1, 9e15, 9e15, false, false, '', '', now() + interval '1 day');`;

describe.skipIf(!databaseUrl)('the migration check on postgres', () => {
  const open = nodePostgres({ settings: { search_path: SCHEMA } });
  const { db } = open;

  beforeAll(async () => {
    const admin = new Client({ connectionString: databaseUrl ?? '' });

    await admin.connect();

    try {
      await admin.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE; CREATE SCHEMA ${SCHEMA}`);
    } finally {
      await admin.end();
    }

    await apply(MIGRATION_UP);
    await apply(USERS);
    await apply(`INSERT INTO users (id, email) VALUES ('u1', 'a@example.com');`);
  });

  afterAll(async () => {
    await open.close();
    await apply(`DROP SCHEMA ${SCHEMA} CASCADE`);
  });

  it('refuses a view of a library table, through which its rows can be deleted', async () => {
    const attack = 'CREATE VIEW tokens AS SELECT * FROM auth_token; DELETE FROM tokens;';

    await apply(
      `INSERT INTO auth_token (purpose, user_id, hash, expires_at) VALUES ('p', 'u1', 'h', now());`,
    );

    expect(await count('auth_token')).toBe(1);
    await apply(attack);
    expect(await count('auth_token')).toBe(0);

    expect(problems(attack)).toEqual([
      'builds a view on auth_token, a library table: its rows could be changed through the view',
    ]);
  });

  it('refuses a view of the user table that can be written through, and passes one that joins', async () => {
    const writable = 'CREATE VIEW people AS SELECT * FROM users;';

    const joined =
      'CREATE VIEW bylines AS SELECT u.id, u.email, p.id AS post FROM users u JOIN posts p ON p.author_id = u.id;';

    await apply(`${writable}\n${joined}`);
    await apply(`UPDATE people SET password_hash = 'changed' WHERE id = 'u1';`);

    const rows = await apply("SELECT password_hash AS hash FROM users WHERE id = 'u1'");

    expect(rows[0]?.['hash']).toBe('changed');
    await expect(apply(`UPDATE bylines SET email = 'x';`)).rejects.toThrow(/cannot update view/u);

    expect(problems(writable)).toHaveLength(1);
    expect(problems(joined)).toEqual([]);
  });

  it('refuses a foreign key that would make a sign-out fail, and passes one with ON DELETE CASCADE', async () => {
    const sessions = new DrizzleSessionStore({ db });
    const blocking = 'CREATE TABLE audit (session_id text REFERENCES auth_session (id));';

    const cascading =
      'CREATE TABLE seen (session_id text REFERENCES auth_session (id) ON DELETE CASCADE);';

    await apply(`${blocking}\n${cascading}\n${sessionRow('s1', 'u1')}\n${sessionRow('s2', 'u1')}`);
    await apply(`INSERT INTO audit VALUES ('s1'); INSERT INTO seen VALUES ('s2');`);

    // The store's delete is what a sign-out runs: the foreign key makes it throw.
    await expect(sessions.delete('u1', ['s1'])).rejects.toThrow();
    expect(await sessions.delete('u1', ['s2'])).toEqual(['s2']);
    expect(await count('seen')).toBe(0);

    expect(problems(blocking)).toHaveLength(1);
    expect(problems(cascading)).toEqual([]);
  });

  it('refuses a foreign key to the token hash without ON UPDATE CASCADE, which makes a new token fail', async () => {
    const tokens = new DrizzleTokenStore({ db });

    const pinned =
      'CREATE TABLE sent (p text, h text, FOREIGN KEY (p, h) REFERENCES auth_token (purpose, hash) ON DELETE CASCADE);';

    const token = { purpose: 'reset', userId: 'u1', expiresAt: Date.now() + 60_000, attempts: 0 };

    await apply(pinned);
    await tokens.put({ ...token, hash: 'first', data: {} });
    await apply(`INSERT INTO sent VALUES ('reset', 'first');`);

    await expect(tokens.put({ ...token, hash: 'second', data: {} })).rejects.toThrow();
    expect(problems(pinned)).toHaveLength(1);
  });

  it('refuses a string with a backslash before a quote, which runs a hidden statement with standard_conforming_strings off', async () => {
    const text = "SELECT 'a\\' ; SELECT '; DROP TABLE victim; --';";

    await apply('CREATE TABLE victim (id int);');
    // As the check reads it (strings standard): two SELECTs, nothing dropped.
    await apply(text);
    expect(await count('victim')).toBe(0);

    await apply(text, '-c standard_conforming_strings=off');
    await expect(count('victim')).rejects.toThrow(/does not exist/u);

    expect(problems(text)).toHaveLength(1);
  });

  it('runs every form it allows on the library tables, and the stores keep working', async () => {
    const allowed = [
      'ALTER TABLE auth_token ADD COLUMN IF NOT EXISTS tries integer DEFAULT 0;',
      'ALTER TABLE auth_token ADD n numeric(10, 2) NULL DEFAULT -1.5;',
      'ALTER TABLE auth_session ADD COLUMN seen timestamp (3) with time zone DEFAULT NULL;',
      "ALTER TABLE auth_session ADD COLUMN meta jsonb DEFAULT '{}'::jsonb;",
      'ALTER TABLE auth_counter ADD COLUMN tags text[] DEFAULT \'{}\', ADD COLUMN "Label" varchar(40);',
      'ALTER TABLE auth_token ADD COLUMN "null" boolean DEFAULT false;',
      'CREATE INDEX CONCURRENTLY IF NOT EXISTS i ON ONLY auth_session USING btree (ip, user_agent);',
      'CREATE INDEX ON auth_token (expires_at);',
      'CREATE TABLE r (p text, h text, FOREIGN KEY (p, h) REFERENCES auth_token (purpose, hash) ON DELETE CASCADE ON UPDATE CASCADE);',
    ];

    for (const statement of allowed) {
      expect(problems(statement), statement).toEqual([]);
      await apply(statement);
    }

    const tokens = new DrizzleTokenStore({ db });
    const token = { purpose: 'verify', userId: 'u1', expiresAt: Date.now() + 60_000, attempts: 0 };

    await tokens.put({ ...token, hash: 'one', data: {} });
    await apply(`INSERT INTO r VALUES ('verify', 'one');`);
    await tokens.put({ ...token, hash: 'two', data: {} });
    expect((await tokens.consume('verify', 'two'))?.userId).toBe('u1');
  });
});
