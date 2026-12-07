// The migration check: the package's own migration passes and its rollback
// is refused; every way of taking away a table, column, NOT NULL or key the
// stores need is refused; additive statements pass. Also the command that
// runs it over a folder.
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { checkMigrationSql, LIBRARY_TABLES } from '../src';
import { parseArguments, run } from '../src/migration-cli';

const MIGRATIONS = new URL('../migrations/', import.meta.url);
const up = readFileSync(new URL('0000_auth_tables.sql', MIGRATIONS), 'utf8');
const down = readFileSync(new URL('down/0000_auth_tables.down.sql', MIGRATIONS), 'utf8');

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

  it('keeps the rollback out of the migrations folder, so a runner of every .sql there never applies it', () => {
    const top = readdirSync(MIGRATIONS, { withFileTypes: true });

    expect(top.filter((e) => e.isFile()).map((e) => e.name)).toEqual(['0000_auth_tables.sql']);
    expect(readdirSync(new URL('down/', MIGRATIONS))).toEqual(['0000_auth_tables.down.sql']);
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

  it.each([
    ['a /* inside a -- comment', '-- note: /*\nDROP TABLE auth_token;\n-- */'],
    ['a -- inside a string', "SELECT '--'; DROP TABLE auth_token;"],
    ['a ; inside a string', "SELECT ';'; ALTER TABLE auth_token DROP COLUMN hash;"],
    ['an escaped quote in an E string', "SELECT E'\\'; DROP TABLE x;'; DROP TABLE auth_token;"],
    ['a doubled quote', "SELECT 'it''s'; DROP TABLE auth_token;"],
    ['a quoted name holding ; and --', 'SELECT 1 AS "a;--b"; DROP TABLE "auth_token";'],
    ['a quoted name with a doubled quote', 'SELECT 1 AS "a"";b"; DROP TABLE "auth_token";'],
    ['a nested block comment', '/* outer /* inner */ still a comment */ DROP TABLE auth_token;'],
    ['a dollar body holding ; and --', 'SELECT $x$ ; -- $x$; DROP TABLE auth_token;'],
  ])('reads past %s and still sees the DROP after it', (_, text) => {
    expect(reasons(text)).toContain(
      text.includes('DROP COLUMN')
        ? 'drops the column auth_token.hash'
        : 'drops the table auth_token',
    );
  });

  it.each([
    ['a closed block comment', '/* ALTER TABLE auth_token DROP COLUMN hash; */ SELECT 1;'],
    ['a line comment', '-- DROP TABLE auth_token;\nSELECT 1;'],
    ['a string', "INSERT INTO notes VALUES ('DROP TABLE auth_token');"],
    ['a nested comment', '/* a /* DROP TABLE auth_token; */ b */ SELECT 1;'],
  ])('ignores a DROP inside %s', (_, text) => {
    expect(reasons(text)).toEqual([]);
  });

  it('reads a DO block and a function body as SQL', () => {
    expect(reasons('DO $$ BEGIN DROP TABLE auth_token; END $$;')).toEqual([
      'drops the table auth_token',
    ]);

    expect(
      reasons(
        'CREATE FUNCTION f() RETURNS void AS $body$\nBEGIN\n  IF true THEN ALTER TABLE auth_counter ALTER COLUMN valid_until DROP NOT NULL; END IF;\nEND $body$ LANGUAGE plpgsql;',
      ),
    ).toEqual(['drops NOT NULL from auth_counter.valid_until']);

    expect(reasons('SELECT $1, a$b$c FROM t;')).toEqual([]);
  });

  it('refuses bodies nested past what it reads, and a body that never closes inside', () => {
    expect(reasons('DO $a$ $b$ $c$ $d$ DROP TABLE auth_token; $d$ $c$ $b$ $a$;')).toEqual([
      'nests dollar-quoted bodies more than 3 deep, so the rest cannot be checked',
    ]);

    expect(reasons('DO $a$ $b$ $c$ SELECT 1; $c$ $b$ $a$;')).toEqual([]);

    expect(reasons("DO $$ SELECT 'oops; $$; DROP TABLE auth_token;")).toEqual([
      'has a string inside a dollar-quoted body that never closes, so the rest cannot be checked (PostgreSQL refuses it too)',
    ]);

    expect(reasons("SELECT e'\\''; DROP TABLE auth_token;")).toEqual([
      'drops the table auth_token',
    ]);
  });

  it.each([
    ['a block comment', 'SELECT 1; /*\nDROP TABLE auth_token;'],
    ['a string', "SELECT 'oops; DROP TABLE auth_token;"],
    ['a quoted name', 'SELECT "oops; DROP TABLE auth_token;'],
    ['a dollar-quoted body', 'DO $$ BEGIN DROP TABLE auth_token; END;'],
  ])('refuses a file with %s that never closes', (kind, text) => {
    expect(reasons(text)).toContain(
      `has ${kind} that never closes, so the rest cannot be checked (PostgreSQL refuses it too)`,
    );
  });

  it('refuses dropping a unique key or index of the library tables, and the user table email key', () => {
    expect(reasons('DROP INDEX auth_token_purpose_hash_key;')).toEqual([
      'drops the key auth_token_purpose_hash_key of auth_token',
    ]);

    expect(reasons('DROP INDEX CONCURRENTLY IF EXISTS auth_session_pkey CASCADE;')).toEqual([
      'drops the key auth_session_pkey of auth_session',
    ]);

    expect(reasons('DROP INDEX auth_session_valid_until_idx;')).toEqual([]);

    expect(reasons('ALTER TABLE users DROP CONSTRAINT users_email_unique;')).toEqual([
      'drops the key users_email_unique of users',
    ]);

    expect(reasons('ALTER TABLE users DROP CONSTRAINT users_email_key;')).toEqual([
      'drops the key users_email_key of users',
    ]);

    expect(reasons('DROP INDEX users_email_unique;')).toEqual([
      'drops the key users_email_unique of users',
    ]);

    expect(reasons('ALTER TABLE users DROP CONSTRAINT users_pkey;')).toEqual([
      'drops the key users_pkey of users',
    ]);

    expect(reasons('ALTER TABLE users ALTER COLUMN email DROP NOT NULL;')).toEqual([
      'drops NOT NULL from users.email',
    ]);

    expect(reasons('ALTER TABLE users ALTER COLUMN deleted_at DROP NOT NULL;')).toEqual([]);
    expect(reasons('ALTER TABLE users DROP CONSTRAINT users_nickname_key;')).toEqual([]);

    expect(
      checkMigrationSql('DROP INDEX accounts_mail_lower_idx;', {
        userTable: {
          name: 'accounts',
          columns: ['account_id', 'mail'],
          constraints: ['accounts_mail_lower_idx'],
        },
      }).map((p) => p.reason),
    ).toEqual(['drops the key accounts_mail_lower_idx of accounts']);
  });

  it.each([
    ['many unclosed comment openers', `/*${'a/*'.repeat(200_000)}`, 1],
    ['many line comment markers', `--${'--'.repeat(200_000)}`, 0],
    ['an ALTER TABLE of many commas', `ALTER TABLE auth_token ${','.repeat(200_000)}(`, 0],
    ['a TRUNCATE of many options', `TRUNCATE x${' cascade'.repeat(50_000)}a`, 0],
    ['many unclosed strings', `${"'a".repeat(200_000)}`, 0],
    ['many dollar openers', `${'$a$ '.repeat(100_000)}`, 0],
    ['many quoted names', `${'"a" '.repeat(100_000)}`, 0],
    ['many statements', `${'SELECT 1; '.repeat(50_000)}`, 0],
  ])('reads %s in linear time', (_, text, problems) => {
    const started = performance.now();

    expect(reasons(text).length).toBeLessThanOrEqual(problems);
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

    expect(
      parseArguments(['--user-table', 'people', '--user-keys', 'people_mail_idx,people_pk', 'a'])
        .options,
    ).toEqual({
      userTable: {
        name: 'people',
        columns: user.userTable.columns,
        constraints: ['people_mail_idx', 'people_pk'],
      },
    });

    expect(parseArguments(['a']).options).toEqual({});

    // A flag at the end with no value: no table, and no columns.
    expect(parseArguments(['a', '--user-columns'])).toEqual({ paths: ['a'], options: {} });
    expect(parseArguments(['a', '--user-table'])).toEqual({ paths: ['a'], options: {} });

    expect(parseArguments(['--user-table', 'people', '--user-keys']).options).toEqual({
      userTable: { name: 'people', columns: user.userTable.columns },
    });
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
