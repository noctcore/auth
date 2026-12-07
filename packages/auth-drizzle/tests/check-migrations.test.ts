// The migration check: the package's own migration passes and its rollback
// is refused; every way of taking away a table, column, NOT NULL or key the
// stores need is refused; additive statements pass. Also the command that
// runs it over a folder.
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { checkMigrationSql, LIBRARY_TABLES } from '../src';
import { parseArguments, run } from '../src/migration-cli';

const MIGRATIONS = new URL('../migrations/', import.meta.url);
const up = readFileSync(new URL('0000_auth_tables.sql', MIGRATIONS), 'utf8');
const down = readFileSync(new URL('0000_auth_tables.down.sql', MIGRATIONS), 'utf8');

const user = {
  userTable: {
    name: 'users',
    columns: ['id', 'email', 'email_verified', 'password_hash', 'deleted_at'],
  },
};

const reasons = (text: string) => checkMigrationSql(text, user).map((p) => p.reason);

describe('the migration check', () => {
  it('reads the protected tables from the Drizzle definitions', () => {
    expect(LIBRARY_TABLES.map((t) => t.name)).toEqual([
      'auth_token',
      'auth_session',
      'auth_session_epoch',
      'auth_counter',
    ]);

    const token = LIBRARY_TABLES[0];

    expect(token?.columns).toContain('hash');
    expect(token?.constraints).toEqual(['auth_token_pkey', 'auth_token_purpose_hash_key']);
    expect(LIBRARY_TABLES[3]?.notNull).toContain('valid_until');
    expect(LIBRARY_TABLES[3]?.constraints).toEqual(['auth_counter_pkey']);
  });

  it("passes the package's own migration, and refuses its rollback", () => {
    expect(checkMigrationSql(up)).toEqual([]);

    expect(checkMigrationSql(down).map((p) => p.reason)).toEqual([
      'drops the table auth_counter',
      'drops the table auth_session_epoch',
      'drops the table auth_session',
      'drops the table auth_token',
    ]);
  });

  it.each([
    ['DROP TABLE "auth_token";', 'drops the table auth_token'],
    ['drop table if exists public.auth_counter cascade;', 'drops the table auth_counter'],
    ['DROP TABLE "posts", "auth_session";', 'drops the table auth_session'],
    ['TRUNCATE auth_session_epoch;', 'empties the table auth_session_epoch'],
    [
      'TRUNCATE TABLE ONLY auth_counter RESTART IDENTITY CASCADE;',
      'empties the table auth_counter',
    ],
    [
      'ALTER TABLE auth_token ADD CONSTRAINT c CHECK (attempts IN (1, 2)), DROP COLUMN expires_at;',
      'drops the column auth_token.expires_at',
    ],
    ['ALTER TABLE "auth_token" DROP COLUMN "hash";', 'drops the column auth_token.hash'],
    [
      'ALTER TABLE auth_session DROP COLUMN IF EXISTS valid_until CASCADE;',
      'drops the column auth_session.valid_until',
    ],
    ['ALTER TABLE "users" DROP COLUMN "password_hash";', 'drops the column users.password_hash'],
    ['ALTER TABLE "users" RENAME COLUMN "email" TO "mail";', 'renames the column users.email'],
    ['ALTER TABLE "auth_counter" RENAME TO "counters";', 'renames the table auth_counter'],
    [
      'ALTER TABLE auth_counter SET SCHEMA archive;',
      'moves the table auth_counter to another schema',
    ],
    [
      'ALTER TABLE "auth_session" ALTER COLUMN "created_at" SET DATA TYPE integer;',
      'changes the type of auth_session.created_at',
    ],
    [
      'ALTER TABLE auth_session ALTER COLUMN created_at TYPE bigint USING created_at::bigint;',
      'changes the type of auth_session.created_at',
    ],
    [
      'ALTER TABLE "auth_counter" ALTER COLUMN "valid_until" DROP NOT NULL;',
      'drops NOT NULL from auth_counter.valid_until',
    ],
    [
      'ALTER TABLE "auth_token" DROP CONSTRAINT "auth_token_purpose_hash_key";',
      'drops the key auth_token_purpose_hash_key of auth_token',
    ],
    [
      'ALTER TABLE auth_session DROP CONSTRAINT IF EXISTS auth_session_pkey;',
      'drops the key auth_session_pkey of auth_session',
    ],
    [
      '/* drizzle-kit */ ALTER TABLE "auth_token" ADD COLUMN "note" text, DROP COLUMN "attempts";',
      'drops the column auth_token.attempts',
    ],
  ])('refuses %s', (statement, reason) => {
    expect(reasons(statement)).toEqual([reason]);
  });

  it.each([
    'CREATE TABLE "posts" ("id" text PRIMARY KEY);',
    'ALTER TABLE "auth_token" ADD COLUMN "note" text;',
    'CREATE INDEX "auth_session_ip_idx" ON "auth_session" ("ip");',
    'ALTER TABLE "users" ADD COLUMN "display_name" text;',
    'ALTER TABLE "users" DROP COLUMN "nickname";',
    'ALTER TABLE "users" ALTER COLUMN "display_name" SET DATA TYPE varchar(80);',
    'ALTER TABLE "auth_session" ALTER COLUMN "attributes" DROP NOT NULL;',
    'ALTER TABLE "auth_token" DROP CONSTRAINT "auth_token_note_check";',
    'DROP TABLE "auth_tokens_old";',
    '-- ALTER TABLE "auth_token" DROP COLUMN "hash";\nSELECT 1;',
  ])('passes %s', (statement) => {
    expect(reasons(statement)).toEqual([]);
  });

  it('checks the user table only when it is named', () => {
    expect(checkMigrationSql('ALTER TABLE users DROP COLUMN email;')).toEqual([]);

    expect(reasons('ALTER TABLE users DROP COLUMN email;')).toEqual([
      'drops the column users.email',
    ]);
  });

  it('splits drizzle-kit statement breakpoints and plain semicolons', () => {
    expect(
      reasons(
        'ALTER TABLE "auth_token" ADD COLUMN "a" text;\n--> statement-breakpoint\nALTER TABLE "auth_token" DROP COLUMN "user_id"',
      ),
    ).toEqual(['drops the column auth_token.user_id']);
  });

  it('removes closed block comments and keeps what an unclosed one would hide', () => {
    expect(reasons('/* ALTER TABLE auth_token DROP COLUMN hash; */ SELECT 1;')).toEqual([]);

    expect(reasons('SELECT 1; /*\nDROP TABLE auth_token;')).toEqual(['drops the table auth_token']);
  });

  it.each([
    ['many unclosed comment openers', `/*${'a/*'.repeat(200_000)}`],
    ['many line comment markers', `--${'--'.repeat(200_000)}`],
    ['an ALTER TABLE of many commas', `ALTER TABLE auth_token ${','.repeat(200_000)}(`],
    ['a TRUNCATE of many options', `TRUNCATE x${' cascade'.repeat(50_000)}a`],
  ])('reads %s in linear time', (_, text) => {
    const started = performance.now();

    expect(reasons(text)).toEqual([]);
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

describe('auth-drizzle-check-migrations', () => {
  const dir = mkdtempSync(join(tmpdir(), 'auth-drizzle-check-'));

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  mkdirSync(join(dir, 'nested'));
  writeFileSync(join(dir, '0000_auth.sql'), up);
  writeFileSync(join(dir, '0000_auth.down.sql'), down);
  writeFileSync(join(dir, 'nested', '0001_users.sql'), 'ALTER TABLE "users" ADD COLUMN "a" text;');
  writeFileSync(join(dir, 'notes.md'), 'DROP TABLE auth_token;');

  it('parses the user table and its columns', () => {
    expect(parseArguments(['a', '--user-table', 'people', 'b'])).toEqual({
      paths: ['a', 'b'],
      options: { userTable: { name: 'people', columns: user.userTable.columns } },
    });

    expect(parseArguments(['--user-table', 'people', '--user-columns', 'pk,mail']).options).toEqual(
      { userTable: { name: 'people', columns: ['pk', 'mail'] } },
    );

    expect(parseArguments(['a']).options).toEqual({});

    // A flag at the end with no value: no table, and no columns.
    expect(parseArguments(['a', '--user-columns'])).toEqual({ paths: ['a'], options: {} });
    expect(parseArguments(['a', '--user-table'])).toEqual({ paths: ['a'], options: {} });
  });

  it('checks a file given by name, a rollback included', () => {
    const lines: string[] = [];

    expect(run([join(dir, '0000_auth.down.sql')], (line) => lines.push(line))).toBe(1);
    expect(lines.at(-1)).toContain('refused 4 statement(s)');
  });

  it('passes a folder of additive migrations, skipping rollbacks and other files', () => {
    const lines: string[] = [];

    expect(run([dir, '--user-table', 'users'], (line) => lines.push(line))).toBe(0);

    expect(lines).toEqual([
      'auth-drizzle: 2 migration file(s) keep every table and column the stores need',
    ]);
  });

  it('exits 1 on an unsafe migration, naming the file and the statement', () => {
    const bad = join(dir, 'nested', '0002_drop.sql');

    writeFileSync(bad, 'ALTER TABLE "users" DROP COLUMN "password_hash";');

    const lines: string[] = [];

    expect(run([dir, '--user-table', 'users'], (line) => lines.push(line))).toBe(1);

    expect(lines[0]).toBe(
      `${bad}: drops the column users.password_hash\n  alter table users drop column password_hash`,
    );

    expect(lines.at(-1)).toContain('refused 1 statement(s)');
    rmSync(bad);
  });

  it('prints its usage without a path', () => {
    const lines: string[] = [];

    expect(run([], (line) => lines.push(line))).toBe(2);
    expect(lines[0]).toMatch(/^usage: /u);
  });
});
