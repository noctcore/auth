// The migration check, an allowlist: the package's own migration and a
// realistic drizzle-kit migration pass; every statement that names a
// protected table, key or index and is not one of the additive forms is
// refused, every bypass found in review included. Also the command that runs
// it over a folder.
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

const touches = (name: string) =>
  `touches ${name} and is not one of the additive forms the check allows`;

const DO_STRING = 'runs a DO block whose body is a string, which the check cannot read';
const FUNCTION_STRING = 'defines a function whose body is a string, which the check cannot read';
const CASCADE = 'drops with CASCADE, which can take a protected table, column or default with it';

// A migration drizzle-kit writes for an app table next to the user table:
// enum and foreign key DO blocks, a policy, a view, a trigger function.
const DRIZZLE_KIT = `CREATE TYPE "public"."role" AS ENUM('member', 'admin');--> statement-breakpoint
DO $$ BEGIN
 CREATE TYPE "public"."status" AS ENUM('draft', 'live');
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE TABLE "posts" (
	"id" text PRIMARY KEY NOT NULL,
	"author_id" text NOT NULL REFERENCES "users"("id"),
	"status" "status" DEFAULT 'draft' NOT NULL,
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
ALTER TABLE "posts" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "posts" ADD CONSTRAINT "posts_author_id_users_id_fk" FOREIGN KEY ("author_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
ALTER TABLE "posts" ADD CONSTRAINT "posts_editor_users_id_fk" FOREIGN KEY ("author_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "posts_author_idx" ON "posts" USING btree ("author_id");--> statement-breakpoint
CREATE POLICY "authors" ON "posts" AS PERMISSIVE FOR ALL TO public USING ("posts"."author_id" = (select "id" from "users" where "users"."email" = current_user));--> statement-breakpoint
CREATE VIEW "public"."author_posts" AS (select "posts"."id", "users"."email" from "posts" join "users" on "users"."id" = "posts"."author_id");--> statement-breakpoint
CREATE OR REPLACE FUNCTION touch_post() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
  NEW.updated_at := now();
  IF NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.author_id) THEN
    RAISE EXCEPTION $m$no author$m$;
  END IF;
  RETURN NEW;
END $fn$;
--> statement-breakpoint
CREATE TRIGGER posts_touch BEFORE UPDATE ON "posts" FOR EACH ROW EXECUTE FUNCTION touch_post();--> statement-breakpoint
COMMENT ON TABLE "auth_token" IS $$one row per pending token; it's hashed$$;--> statement-breakpoint
GRANT SELECT ON "auth_session" TO reporting;`;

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
    expect(token?.otherNames).toEqual(['auth_token_expires_at_idx']);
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
      touches('auth_counter'),
      touches('auth_session_epoch'),
      touches('auth_session'),
      touches('auth_token'),
    ]);
  });

  it('passes a realistic drizzle-kit migration of an app table that refers to the protected ones', () => {
    expect(checkMigrationSql(DRIZZLE_KIT, user)).toEqual([]);
  });

  // Every statement here names a protected table, key or index and is not
  // one of the additive forms. Each bypass reported in earlier reviews is
  // kept here and is now refused by construction.
  it.each([
    ['DROP TABLE "auth_token";', [touches('auth_token')]],
    ['drop table if exists public.auth_counter cascade;', [touches('auth_counter')]],
    ['DROP TABLE "posts", "auth_session";', [touches('auth_session')]],
    ['TRUNCATE auth_session_epoch;', [touches('auth_session_epoch')]],
    ['TRUNCATE TABLE ONLY auth_counter RESTART IDENTITY CASCADE;', [touches('auth_counter')]],
    ['TRUNCATE posts, ONLY auth_counter, auth_token *;', [touches('auth_counter')]],
    [
      'ALTER TABLE auth_token ADD CONSTRAINT c CHECK (attempts IN (1, 2)), DROP COLUMN expires_at;',
      [touches('auth_token')],
    ],
    ['ALTER TABLE "auth_token" DROP COLUMN "hash";', [touches('auth_token')]],
    [
      'ALTER TABLE auth_session DROP COLUMN IF EXISTS valid_until CASCADE;',
      [touches('auth_session')],
    ],
    ['ALTER TABLE "users" DROP COLUMN "password_hash";', [touches('users')]],
    ['ALTER TABLE "users" RENAME COLUMN "email" TO "mail";', [touches('users')]],
    ['ALTER TABLE "auth_counter" RENAME TO "counters";', [touches('auth_counter')]],
    ['ALTER TABLE auth_counter SET SCHEMA archive;', [touches('auth_counter')]],
    [
      'ALTER TABLE "auth_session" ALTER COLUMN "created_at" SET DATA TYPE integer;',
      [touches('auth_session')],
    ],
    [
      'ALTER TABLE auth_session ALTER COLUMN created_at TYPE bigint USING created_at::bigint;',
      [touches('auth_session')],
    ],
    [
      'ALTER TABLE "auth_counter" ALTER COLUMN "valid_until" DROP NOT NULL;',
      [touches('auth_counter')],
    ],
    ['ALTER TABLE users ALTER COLUMN email DROP NOT NULL;', [touches('users')]],
    [
      'ALTER TABLE "auth_token" DROP CONSTRAINT "auth_token_purpose_hash_key";',
      [touches('auth_token')],
    ],
    [
      'ALTER TABLE auth_session DROP CONSTRAINT IF EXISTS auth_session_pkey;',
      [touches('auth_session')],
    ],
    [
      '/* drizzle-kit */ ALTER TABLE "auth_token" ADD COLUMN "note" text, DROP COLUMN "attempts";',
      [touches('auth_token')],
    ],
    ['ALTER TABLE users DROP CONSTRAINT users_email_unique;', [touches('users')]],
    ['DROP INDEX auth_token_purpose_hash_key;', [touches('auth_token_purpose_hash_key')]],
    [
      'DROP INDEX CONCURRENTLY IF EXISTS auth_session_pkey CASCADE;',
      [touches('auth_session_pkey')],
    ],
    ['DROP INDEX auth_session_valid_until_idx;', [touches('auth_session_valid_until_idx')]],
    ['DROP INDEX users_email_unique;', [touches('users_email_unique')]],
    // A non-ASCII dollar tag still opens a DO body.
    ['DO $é$ BEGIN DROP TABLE auth_token; END $é$;', [touches('auth_token')]],
    ['DO $ключ$ BEGIN DROP TABLE auth_session; END $ключ$;', [touches('auth_session')]],
    // Bodies the check cannot read.
    ["DO 'BEGIN DROP TABLE auth_counter; END';", [DO_STRING]],
    ["DO LANGUAGE plpgsql E'BEGIN DROP TABLE auth_counter; END';", [DO_STRING]],
    [
      "CREATE OR REPLACE FUNCTION wipe() RETURNS void LANGUAGE plpgsql AS 'BEGIN DROP TABLE auth_token; END';",
      [FUNCTION_STRING],
    ],
    ["CREATE PROCEDURE wipe() LANGUAGE sql AS 'TRUNCATE auth_token';", [FUNCTION_STRING]],
    [
      "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN DO 'BEGIN DROP TABLE auth_token; END'; END $$;",
      [DO_STRING],
    ],
    // Table forms with a star, ONLY or parentheses.
    ['ALTER TABLE auth_session * DROP COLUMN ip;', [touches('auth_session')]],
    ['ALTER TABLE auth_session*DROP COLUMN ip;', [touches('auth_session')]],
    ['ALTER TABLE IF EXISTS ONLY auth_token DROP COLUMN hash;', [touches('auth_token')]],
    ['ALTER TABLE ONLY (auth_token) DROP COLUMN hash;', [touches('auth_token')]],
    // Statements that reach protected tables without naming them.
    ['DROP SCHEMA public CASCADE;', [CASCADE]],
    ['DROP EXTENSION citext CASCADE;', [CASCADE]],
    ['DROP TYPE "public"."role" CASCADE;', [CASCADE]],
    ['DROP SEQUENCE users_id_seq CASCADE;', [CASCADE, touches('users_id_seq')]],
    ['DROP OWNED BY app_owner;', ['drops everything a role owns, the protected tables included']],
    [
      'ALTER SCHEMA public RENAME TO archive;',
      ['renames a schema, which moves the protected tables out of reach'],
    ],
    // Rules, deletes, renames.
    ['CREATE RULE keep AS ON INSERT TO auth_token DO INSTEAD NOTHING;', [touches('auth_token')]],
    [
      'CREATE OR REPLACE RULE hide AS ON UPDATE TO public.users DO INSTEAD NOTHING;',
      [touches('users')],
    ],
    ['CREATE RULE r AS ON INSERT TO posts DO ALSO DELETE FROM users;', [touches('users')]],
    ['DELETE FROM auth_session WHERE true;', [touches('auth_session')]],
    [
      'WITH gone AS (DELETE FROM ONLY auth_token RETURNING id) SELECT count(*) FROM gone;',
      [touches('auth_token')],
    ],
    ['DO $$ BEGIN DELETE FROM auth_counter; END $$;', [touches('auth_counter')]],
    ['EXPLAIN ANALYZE DELETE FROM auth_token;', [touches('auth_token')]],
    [
      'ALTER TABLE auth_token RENAME CONSTRAINT auth_token_purpose_hash_key TO k; ALTER TABLE auth_token DROP CONSTRAINT k;',
      [touches('auth_token'), touches('auth_token')],
    ],
    [
      'ALTER INDEX IF EXISTS users_email_unique RENAME TO old_email;',
      [touches('users_email_unique')],
    ],
    ['ALTER INDEX auth_token RENAME TO t; DROP TABLE t;', [touches('auth_token')]],
    ['ALTER TABLE app.users DROP COLUMN email;', [touches('users')]],
    // Reported in round 3.
    ['ALTER TABLE"auth_token"DROP COLUMN"hash";', [touches('auth_token')]],
    ['DELETE FROM auth_token"x";', [touches('auth_token')]],
    ['ALTER TABLE auth_token_pkey RENAME TO k2;', [touches('auth_token_pkey')]],
    ['ALTER VIEW auth_token RENAME COLUMN hash TO h2;', [touches('auth_token')]],
    ['ALTER MATERIALIZED VIEW auth_session RENAME COLUMN ip TO addr;', [touches('auth_session')]],
    ['ALTER FOREIGN TABLE auth_counter RENAME COLUMN key TO k;', [touches('auth_counter')]],
    [
      'MERGE INTO auth_token t USING expired e ON t.hash = e.hash WHEN MATCHED THEN DELETE;',
      [touches('auth_token')],
    ],
    ['UPDATE auth_session SET valid_until = now();', [touches('auth_session')]],
    ['UPDATE ONLY users SET password_hash = NULL;', [touches('users')]],
    ['COPY auth_counter FROM stdin;', [touches('auth_counter')]],
    ['ALTER TABLE auth_token ENABLE ROW LEVEL SECURITY;', [touches('auth_token')]],
    ['ALTER TABLE auth_session ALTER COLUMN epoch DROP DEFAULT;', [touches('auth_session')]],
    ['REVOKE ALL ON auth_token FROM app;', [touches('auth_token')]],
    [
      'CREATE TRIGGER t BEFORE INSERT ON auth_session FOR EACH ROW EXECUTE FUNCTION f();',
      [touches('auth_session')],
    ],
    ['LOCK TABLE auth_session_epoch IN ACCESS EXCLUSIVE MODE;', [touches('auth_session_epoch')]],
    // A quoted name cannot pass for several words.
    ['CREATE POLICY "x on posts" ON users AS RESTRICTIVE USING (false);', [touches('users')]],
    // Additions a library table cannot take.
    ['ALTER TABLE auth_token ADD COLUMN note text NOT NULL;', [touches('auth_token')]],
    ['ALTER TABLE auth_counter ADD COLUMN k int PRIMARY KEY;', [touches('auth_counter')]],
    ['ALTER TABLE auth_token ADD CONSTRAINT one UNIQUE (user_id);', [touches('auth_token')]],
    ['ALTER TABLE auth_session ADD CHECK (epoch < 0);', [touches('auth_session')]],
    // Writes into a protected table, and tables built on one.
    ["INSERT INTO auth_session (id) VALUES ('s');", [touches('auth_session')]],
    [
      "INSERT INTO users (id, email) VALUES ('a', 'b') ON CONFLICT (email) DO UPDATE SET password_hash = NULL;",
      [touches('users')],
    ],
    ['CREATE TABLE shadow () INHERITS (users);', [touches('users')]],
    ['CREATE TABLE IF NOT EXISTS auth_token (x int) INHERITS (posts);', [touches('auth_token')]],
    ['CREATE TABLE copy AS SELECT * FROM auth_token;', [touches('auth_token')]],
    ['CREATE OR REPLACE VIEW auth_counter AS SELECT 1;', [touches('auth_counter')]],
    ['CREATE POLICY p ON auth_token USING (false);', [touches('auth_token')]],
    // Writes inside function bodies.
    [
      'DO $$ DECLARE r record; BEGIN FOR r IN DELETE FROM auth_token RETURNING * LOOP END LOOP; END $$;',
      [touches('auth_token')],
    ],
    [
      'CREATE FUNCTION f() RETURNS SETOF auth_token LANGUAGE plpgsql AS $$ BEGIN RETURN QUERY DELETE FROM auth_token RETURNING *; END $$;',
      [touches('auth_token')],
    ],
    [
      'CREATE FUNCTION f() RETURNS void LANGUAGE sql BEGIN ATOMIC DELETE FROM auth_token; END;',
      [touches('auth_token')],
    ],
  ])('refuses %s', (text, expected) => {
    expect(reasons(text)).toEqual(expected);
  });

  it.each([
    'CREATE TABLE "posts" ("id" text PRIMARY KEY);',
    'ALTER TABLE "auth_token" ADD COLUMN "note" text;',
    'ALTER TABLE auth_token ADD COLUMN IF NOT EXISTS tries integer NOT NULL DEFAULT 0;',
    'ALTER TABLE auth_token ADD CONSTRAINT auth_token_user_fk FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;',
    'CREATE INDEX "auth_session_ip_idx" ON "auth_session" ("ip");',
    'CREATE UNIQUE INDEX CONCURRENTLY users_name_idx ON users (display_name);',
    'ALTER TABLE "users" ADD COLUMN "display_name" text NOT NULL;',
    'ALTER TABLE users ADD CONSTRAINT users_name_check CHECK (length(display_name) > 0);',
    'DROP TABLE "auth_tokens_old";',
    'DROP TABLE posts CASCADE;',
    'DROP TYPE "public"."role";',
    'DROP SCHEMA archive;',
    '-- ALTER TABLE "auth_token" DROP COLUMN "hash";\nSELECT 1;',
    "COMMENT ON COLUMN users.email IS 'sign-in address';",
    'SELECT count(*) FROM auth_token;',
    "SELECT $$it's a string, not code: DROP TABLE auth_token$$;",
    "INSERT INTO users (id, email) VALUES ('admin', 'admin@example.com') ON CONFLICT DO NOTHING;",
    'INSERT INTO posts (author_id) SELECT id FROM users;',
    'UPDATE posts SET author_id = (SELECT id FROM users LIMIT 1);',
    'DELETE FROM posts USING users WHERE posts.author_id = users.id AND users.deleted_at IS NOT NULL;',
    'MERGE INTO posts p USING users u ON p.author_id = u.id WHEN MATCHED THEN DELETE;',
    'CREATE MATERIALIZED VIEW user_count AS SELECT count(*) FROM users;',
    "DO $$ BEGIN INSERT INTO posts (id) VALUES ('a') ON CONFLICT DO NOTHING; END $$;",
    'DO $$ BEGIN IF EXISTS (SELECT 1 FROM users) THEN RAISE NOTICE $m$x$m$; END IF; END $$;',
    'DO $$ DECLARE n int; BEGIN n := (SELECT count(*) FROM auth_session); PERFORM pg_sleep(0); END $$;',
    "CREATE FUNCTION f(a text DEFAULT 'x') RETURNS text LANGUAGE sql AS $$ SELECT a $$;",
    'CREATE RULE keep AS ON INSERT TO posts DO INSTEAD NOTHING;',
    'ALTER INDEX posts_title_idx RENAME TO posts_heading_idx;',
    'ALTER TABLE posts * DROP COLUMN body;',
    'ALTER TABLE posts ADD CONSTRAINT posts_author_fk FOREIGN KEY (author_id) REFERENCES public.users(id);',
    `ALTER TABLE posts ${Array.from({ length: 150 }, (_, i) => `DROP COLUMN c${i}`).join(', ')};`,
  ])('passes %s', (text) => {
    expect(reasons(text)).toEqual([]);
  });

  it('checks the user table only when it is named, under any schema and case', () => {
    expect(checkMigrationSql('ALTER TABLE users DROP COLUMN email;')).toEqual([]);

    expect(reasons('ALTER TABLE users DROP COLUMN nickname;')).toEqual([touches('users')]);
    expect(reasons('ALTER TABLE "Users" DROP COLUMN email;')).toEqual([touches('users')]);

    expect(
      checkMigrationSql('DROP INDEX accounts_mail_lower_idx;', {
        userTable: {
          name: 'app.accounts',
          columns: ['account_id', 'mail'],
          constraints: ['accounts_mail_lower_idx'],
        },
      }).map((p) => p.reason),
    ).toEqual([touches('accounts_mail_lower_idx')]);
  });

  it('splits drizzle-kit statement breakpoints and plain semicolons', () => {
    expect(
      checkMigrationSql(
        'ALTER TABLE "auth_token" ADD COLUMN "a" text;\n--> statement-breakpoint\nALTER TABLE "auth_token" DROP COLUMN "user_id"',
        user,
      ),
    ).toEqual([
      { statement: 'alter table auth_token drop column user_id', reason: touches('auth_token') },
    ]);
  });

  it.each([
    ['a /* inside a -- comment', '-- note: /*\nDROP TABLE auth_token;\n-- */'],
    ['a -- inside a string', "SELECT '--'; DROP TABLE auth_token;"],
    ['a ; inside a string', "SELECT ';'; ALTER TABLE auth_token DROP COLUMN hash;"],
    ['an escaped quote in an E string', "SELECT E'\\'; DROP TABLE x;'; DROP TABLE auth_token;"],
    ['an escaped quote in an e string', "SELECT e'\\''; DROP TABLE auth_token;"],
    ['a doubled quote', "SELECT 'it''s'; DROP TABLE auth_token;"],
    ['a quoted name holding ; and --', 'SELECT 1 AS "a;--b"; DROP TABLE "auth_token";'],
    ['a quoted name with a doubled quote', 'SELECT 1 AS "a"";b"; DROP TABLE "auth_token";'],
    ['a nested block comment', '/* outer /* inner */ still a comment */ DROP TABLE auth_token;'],
    ['a dollar string holding ; and --', 'SELECT $x$ ; -- $x$; DROP TABLE auth_token;'],
  ])('reads past %s and still sees the DROP after it', (_, text) => {
    expect(reasons(text)).toEqual([touches('auth_token')]);
  });

  it.each([
    ['a closed block comment', '/* ALTER TABLE auth_token DROP COLUMN hash; */ SELECT 1;'],
    ['a line comment', '-- DROP TABLE auth_token;\nSELECT 1;'],
    ['a string', "INSERT INTO notes VALUES ('DROP TABLE auth_token');"],
    ['a nested comment', '/* a /* DROP TABLE auth_token; */ b */ SELECT 1;'],
    ['a dollar string constant', 'COMMENT ON TABLE posts IS $c$DROP TABLE auth_token;$c$;'],
  ])('ignores a DROP inside %s', (_, text) => {
    expect(reasons(text)).toEqual([]);
  });

  it('reads a DO block and a function body as SQL, and a dollar string elsewhere as a string', () => {
    expect(
      reasons(
        'CREATE FUNCTION f() RETURNS void AS $body$\nBEGIN\n  IF true THEN ALTER TABLE auth_counter ALTER COLUMN valid_until DROP NOT NULL; END IF;\nEND $body$ LANGUAGE plpgsql;',
      ),
    ).toEqual([touches('auth_counter')]);

    expect(reasons('DO LANGUAGE plpgsql $$ BEGIN DROP TABLE auth_token; END $$;')).toEqual([
      touches('auth_token'),
    ]);

    expect(reasons('DO /* c */ $$ BEGIN DROP TABLE auth_token; END $$;')).toEqual([
      touches('auth_token'),
    ]);

    expect(reasons('SELECT $1, a$b$c FROM t;')).toEqual([]);
    expect(reasons("SELECT $$it's$$, $q$ DROP TABLE auth_token $q$;")).toEqual([]);
  });

  it('refuses bodies nested past what it reads, and a body that never closes inside', () => {
    expect(
      reasons(
        'DO $a$ BEGIN DO $b$ BEGIN DO $c$ BEGIN DO $d$ BEGIN DROP TABLE auth_token; END $d$; END $c$; END $b$; END $a$;',
      ),
    ).toEqual(['nests code bodies more than 3 deep, so the rest cannot be checked']);

    expect(
      reasons('DO $a$ BEGIN DO $b$ BEGIN DO $c$ BEGIN PERFORM 1; END $c$; END $b$; END $a$;'),
    ).toEqual([]);

    expect(reasons("DO $$ SELECT 'oops; $$; DROP TABLE auth_token;")).toEqual([
      'has a string inside a code body that never closes, so the rest cannot be checked',
    ]);
  });

  it.each([
    ['a block comment', 'SELECT 1; /*\nDROP TABLE auth_token;'],
    ['a string', "SELECT 'oops; DROP TABLE auth_token;"],
    ['a quoted name', 'SELECT "oops; DROP TABLE auth_token;'],
    ['a dollar-quoted string or body', 'DO $$ BEGIN DROP TABLE auth_token; END;'],
  ])('refuses a file with %s that never closes', (kind, text) => {
    expect(reasons(text)).toContain(`has ${kind} that never closes, so the rest cannot be checked`);
  });

  it.each([
    ['in a statement', 'ALTER TABLE U&"auth_token" DROP COLUMN hash;'],
    ['with escapes', 'DROP TABLE U&"\\0061uth_token";'],
    ['with UESCAPE', 'DROP TABLE U&"!0061uth_token" UESCAPE \'!\';'],
    ['in lowercase', 'DROP TABLE u&"auth_token";'],
    ['inside a DO body', 'DO $$ BEGIN DROP TABLE U&"auth_token"; END $$;'],
  ])('refuses a U& quoted name %s, which it does not decode', (_, text) => {
    expect(reasons(text)).toEqual([
      'has a U& quoted name, which the check does not decode, so the rest cannot be checked',
    ]);
  });

  it('reads a name ending in u or an & before a quote as usual', () => {
    expect(reasons('SELECT 1 AS menu&"x";')).toEqual([]);
    expect(reasons('DROP TABLE xu&"auth_token";')).toEqual([touches('auth_token')]);
  });

  it.each([
    ['many unclosed comment openers', `/*${'a/*'.repeat(200_000)}`],
    ['many line comment markers', `--${'--'.repeat(200_000)}`],
    ['an ALTER TABLE of many commas', `ALTER TABLE auth_token ${','.repeat(200_000)}(`],
    ['a TRUNCATE of many options', `TRUNCATE x${' cascade'.repeat(50_000)}a`],
    ['many unclosed strings', `${"'a".repeat(200_000)}`],
    ['many dollar openers', `${'$a$ '.repeat(100_000)}`],
    ['many dollar strings', `SELECT ${'$a$x$a$ '.repeat(100_000)}`],
    ['many DO bodies', `${'DO $$ BEGIN END $$; '.repeat(30_000)}`],
    ['many quoted names', `${'"a b.c" '.repeat(100_000)}`],
    ['many statements', `${'SELECT 1; '.repeat(50_000)}`],
    ['a word of many dollar signs', `SELECT ${'a$'.repeat(200_000)}`],
    ['many schema-like names', `SELECT ${'a.'.repeat(200_000)}`],
    ['many control words in a body', `DO $$ ${'begin then '.repeat(100_000)} $$`],
    ['many protected names', `SELECT ${'auth_token '.repeat(100_000)}`],
    ['many REFERENCES', `CREATE TABLE p (${'a int references users, '.repeat(50_000)})`],
  ])('reads %s in linear time', (_, text) => {
    const started = performance.now();

    expect(reasons(text).length).toBeLessThanOrEqual(2);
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

    // A flag at the end with no value: no table.
    expect(parseArguments(['a', '--user-table'])).toEqual({ paths: ['a'], options: {} });

    expect(parseArguments(['--user-table', 'people', '--user-keys']).options).toEqual({
      userTable: { name: 'people', columns: user.userTable.columns },
    });
  });

  it('refuses user columns or keys without a user table, which would check nothing', () => {
    for (const flag of ['--user-keys', '--user-columns']) {
      const lines: string[] = [];

      expect(run([dir, flag, 'people_mail_idx'], (line) => lines.push(line))).toBe(2);
      expect(lines).toEqual([`auth-drizzle-check-migrations: ${flag} needs --user-table <name>`]);
    }

    expect(parseArguments(['a', '--user-columns']).error).toBe(
      '--user-columns needs --user-table <name>',
    );
  });

  it('takes a schema prefix off the user table, as off the statements', () => {
    const other = mkdtempSync(join(tmpdir(), 'auth-drizzle-schema-'));
    const bad = join(other, '0002_mail.sql');

    writeFileSync(bad, 'ALTER TABLE "app"."users" DROP COLUMN "email";');

    for (const table of ['app.users', 'public.users', 'Users']) {
      const lines: string[] = [];

      expect(run([bad, '--user-table', table], (line) => lines.push(line))).toBe(1);

      expect(lines[0]).toBe(
        `${bad}: touches users and is not one of the additive forms the check allows\n  alter table app.users drop column email`,
      );
    }

    rmSync(other, { recursive: true, force: true });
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
      `${bad}: touches users and is not one of the additive forms the check allows\n  alter table users drop column password_hash`,
    );

    expect(lines.at(-1)).toContain('refused 1 statement(s)');

    // A file reviewed by hand can be left out, by any spelling of its path.
    const allowed: string[] = [];

    expect(
      run(
        [dir, '--user-table', 'users', '--allow', join(dir, 'nested', '.', '0002_drop.sql')],
        (line) => allowed.push(line),
      ),
    ).toBe(0);

    expect(allowed).toEqual([
      `${bad}: left out by --allow (reviewed by hand)`,
      'auth-drizzle: 2 migration file(s) keep every table and column the stores need',
    ]);

    expect(parseArguments(['a', '--allow']).allow).toBeUndefined();
    rmSync(bad);
  });

  it('prints its usage without a path', () => {
    const lines: string[] = [];

    expect(run([], (line) => lines.push(line))).toBe(2);
    expect(lines[0]).toMatch(/^usage: /u);
  });
});
