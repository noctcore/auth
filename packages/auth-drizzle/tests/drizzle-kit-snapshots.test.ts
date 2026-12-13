// The shipped migrations folder is a drizzle-kit folder: meta/ was generated
// from src/tables.ts, so generate against that schema writes nothing, and a
// new column writes one statement that only adds it. A schema that leaves the
// OAuth tables out writes DROP TABLE ... CASCADE for them. The hand-written
// SQL stays (IF NOT EXISTS, comments); generate diffs the snapshots, not the SQL.
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const PACKAGE = fileURLToPath(new URL('..', import.meta.url));
const MIGRATIONS = join(PACKAGE, 'migrations');
const TABLES = join(PACKAGE, 'src', 'tables.ts');
const KIT = join(PACKAGE, 'node_modules', 'drizzle-kit', 'bin.cjs');

const TABLE_EXPORTS = [
  'authCounters',
  'authProviderAccountOwners',
  'authProviderAccounts',
  'authSessionEpochs',
  'authSessions',
  'authTokens',
];

const WITHOUT_OAUTH = ['authCounters', 'authSessionEpochs', 'authSessions', 'authTokens'];

const scratch: string[] = [];

afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function sqlText(dir: string): Record<string, string> {
  return Object.fromEntries(
    readdirSync(dir)
      .filter((name) => name.endsWith('.sql'))
      .sort()
      .map((name) => [name, readFileSync(join(dir, name), 'utf8')]),
  );
}

/** A copy of the shipped folder inside the package, so the schema's drizzle-orm resolves. */
function copyMigrations(): string {
  const dir = mkdtempSync(join(PACKAGE, '.drizzle-kit-scratch-'));

  scratch.push(dir);
  cpSync(MIGRATIONS, join(dir, 'migrations'), { recursive: true });

  return dir;
}

function writeSchema(dir: string, from: string, names: readonly string[] = TABLE_EXPORTS): string {
  const path = join(dir, 'schema.ts');

  writeFileSync(path, `export { ${names.join(', ')} } from ${JSON.stringify(from)};\n`);

  return path;
}

interface JournalRow {
  idx: number;
  version: string;
  when: number;
  tag: string;
}

function record(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;

  return value as Record<string, unknown>;
}

function journalRow(value: unknown): JournalRow | undefined {
  const row = record(value);
  const idx = row?.['idx'];
  const version = row?.['version'];
  const when = row?.['when'];
  const tag = row?.['tag'];

  if (
    typeof idx !== 'number' ||
    typeof version !== 'string' ||
    typeof when !== 'number' ||
    typeof tag !== 'string'
  ) {
    return undefined;
  }

  return { idx, version, when, tag };
}

/** Tags match the sql basenames in order, idx is 0..n, when increases, dialect and versions agree. */
function journalProblems(migrations: string): string[] {
  const parsed: unknown = JSON.parse(
    readFileSync(join(migrations, 'meta', '_journal.json'), 'utf8'),
  );

  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    !('version' in parsed) ||
    !('dialect' in parsed) ||
    !('entries' in parsed) ||
    typeof parsed.version !== 'string' ||
    typeof parsed.dialect !== 'string' ||
    !Array.isArray(parsed.entries)
  ) {
    return ['meta/_journal.json is not a drizzle-kit journal'];
  }

  const problems: string[] = [];

  const sqlTags = readdirSync(migrations)
    .filter((name) => name.endsWith('.sql'))
    .sort()
    .map((name) => name.slice(0, -'.sql'.length));

  if (parsed.dialect !== 'postgresql') problems.push(`dialect is ${parsed.dialect}`);

  const tags: string[] = [];
  let previousWhen = Number.NEGATIVE_INFINITY;

  for (const [index, entry] of parsed.entries.entries()) {
    const row = journalRow(entry);

    if (row === undefined) {
      problems.push(`entry ${index} is not a journal entry`);
      continue;
    }

    tags.push(row.tag);

    if (row.idx !== index) problems.push(`${row.tag} idx is ${row.idx}, not ${index}`);

    if (!(row.when > previousWhen)) problems.push(`${row.tag} when does not increase`);

    previousWhen = row.when;

    if (row.version !== parsed.version) {
      problems.push(`${row.tag} version ${row.version} is not journal version ${parsed.version}`);
    }

    const snapshotName = `${String(row.idx).padStart(4, '0')}_snapshot.json`;
    const snapshotPath = join(migrations, 'meta', snapshotName);

    if (!existsSync(snapshotPath)) {
      problems.push(`${row.tag} snapshot ${snapshotName} is missing`);
      continue;
    }

    const snapshot = record(JSON.parse(readFileSync(snapshotPath, 'utf8')) as unknown);
    const version = snapshot?.['version'];
    const dialect = snapshot?.['dialect'];

    if (version !== parsed.version) {
      problems.push(`${row.tag} snapshot version does not match journal version ${parsed.version}`);
    }

    if (dialect !== 'postgresql') problems.push(`${row.tag} snapshot dialect is not postgresql`);
  }

  if (tags.join('\n') !== sqlTags.join('\n')) {
    problems.push(`tags ${tags.join(', ')} are not the sql files ${sqlTags.join(', ')}`);
  }

  return problems;
}

/**
 * drizzle-kit prefixes `out` with `./`, so an absolute path becomes `.//Users/...` and the read misses.
 * It also compiles the path as a glob, so a Windows `\` is an escape (`\schema.ts` loses the `.ts`).
 */
function fromPackage(path: string): string {
  const rel = relative(PACKAGE, path).replaceAll('\\', '/');

  return rel.startsWith('.') ? rel : `./${rel}`;
}

function generate(dir: string, schema: string, name: string): string {
  const config = join(dir, 'drizzle.config.ts');

  writeFileSync(
    config,
    `import { defineConfig } from 'drizzle-kit';\n` +
      `export default defineConfig({ dialect: 'postgresql', schema: ${JSON.stringify(fromPackage(schema))}, out: ${JSON.stringify(fromPackage(join(dir, 'migrations')))} });\n`,
  );

  const result = spawnSync(
    process.execPath,
    [KIT, 'generate', '--config', fromPackage(config), '--name', name],
    {
      cwd: PACKAGE,
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, CI: '1' },
    },
  );

  const output = `${result.stdout ?? ''}\n${result.stderr ?? ''}`;

  if (result.status !== 0 || output.includes('Error:'))
    throw new Error(`drizzle-kit generate exited ${result.status}\n${output}`);

  return output;
}

describe('drizzle-kit snapshots shipped with the migrations', () => {
  // generate spawns drizzle-kit, which is slower than vitest's default 5s.
  it('writes no migration for the library schema', { timeout: 60_000 }, () => {
    const dir = copyMigrations();
    const before = sqlText(join(dir, 'migrations'));

    expect(journalProblems(join(dir, 'migrations'))).toEqual([]);

    const output = generate(dir, writeSchema(dir, TABLES), 'should_not_write');

    expect(output).toContain('No schema changes, nothing to migrate');
    expect(sqlText(join(dir, 'migrations'))).toEqual(before);
  });

  it('writes one statement when a column is added', { timeout: 60_000 }, () => {
    const dir = copyMigrations();
    const needle = "attempts: integer('attempts').notNull().default(0),\n";
    const source = readFileSync(TABLES, 'utf8');

    expect(source).toContain(needle);

    const tables = join(dir, 'tables.ts');

    writeFileSync(tables, source.replace(needle, `${needle}    note: text('note'),\n`));

    const before = sqlText(join(dir, 'migrations'));

    generate(dir, writeSchema(dir, tables), 'note_column');

    const after = sqlText(join(dir, 'migrations'));

    for (const name of Object.keys(before)) expect(after[name]).toBe(before[name]);

    const created = Object.keys(after).filter((name) => !(name in before));

    expect(created).toEqual(['0002_note_column.sql']);

    expect(after['0002_note_column.sql']?.trim()).toBe(
      'ALTER TABLE "auth_token" ADD COLUMN "note" text;',
    );
  });

  it(
    'writes DROP TABLE CASCADE when the schema omits the OAuth tables',
    { timeout: 60_000 },
    () => {
      const dir = copyMigrations();
      const before = sqlText(join(dir, 'migrations'));

      generate(dir, writeSchema(dir, TABLES, WITHOUT_OAUTH), 'drop_oauth');

      const after = sqlText(join(dir, 'migrations'));

      for (const name of Object.keys(before)) expect(after[name]).toBe(before[name]);

      const created = Object.keys(after).filter((name) => !(name in before));

      expect(created).toHaveLength(1);

      const written = created.map((name) => after[name] ?? '').join('\n');

      expect(written).toContain('DROP TABLE "auth_provider_account_owner" CASCADE;');
      expect(written).toContain('DROP TABLE "auth_provider_account" CASCADE;');
    },
  );

  it('rejects a journal tag that is not the sql basename', () => {
    const dir = copyMigrations();
    const journalPath = join(dir, 'migrations', 'meta', '_journal.json');
    const parsed: unknown = JSON.parse(readFileSync(journalPath, 'utf8'));

    if (typeof parsed !== 'object' || parsed === null || !('entries' in parsed)) {
      throw new Error('shipped journal has no entries');
    }

    if (!Array.isArray(parsed.entries)) throw new Error('shipped journal entries are not a list');

    const first = record((parsed.entries as unknown[])[0]);

    if (first === undefined) throw new Error('shipped journal entry has no tag');

    first['tag'] = '0000_renamed';
    writeFileSync(journalPath, `${JSON.stringify(parsed, null, 2)}\n`);

    expect(journalProblems(join(dir, 'migrations')).join('\n')).toContain('0000_renamed');
  });

  // The example kits add their own users table on top of the shipped snapshots.
  // Copied in: the peer-floor job does not build the example, so its
  // node_modules copy of this package has no dist. The import points at src/tables.ts.
  it.each([
    ['examples/nestjs-drizzle/src/schema.ts', 'examples/nestjs-drizzle/drizzle'],
    ['examples/nextjs-drizzle/src/lib/schema.ts', 'examples/nextjs-drizzle/drizzle'],
  ])('continues from %s without a new migration', { timeout: 60_000 }, (schema, drizzle) => {
    const dir = mkdtempSync(join(PACKAGE, '.drizzle-kit-scratch-'));

    scratch.push(dir);
    cpSync(join(PACKAGE, '..', '..', drizzle), join(dir, 'migrations'), { recursive: true });

    const spec = relative(dir, TABLES).replaceAll('\\', '/');
    const copied = join(dir, 'schema.ts');

    writeFileSync(
      copied,
      readFileSync(join(PACKAGE, '..', '..', schema), 'utf8').replaceAll(
        "from '@noctcore/auth-drizzle'",
        `from ${JSON.stringify(spec.startsWith('.') ? spec : `./${spec}`)}`,
      ),
    );

    const before = sqlText(join(dir, 'migrations'));
    const output = generate(dir, copied, 'should_not_write');

    expect(output).toContain('No schema changes, nothing to migrate');

    expect(sqlText(join(dir, 'migrations'))).toEqual(before);
  });

  it('packs the meta files into the published tarball', () => {
    expect(existsSync(KIT)).toBe(true);

    const out = mkdtempSync(join(tmpdir(), 'auth-drizzle-pack-'));

    scratch.push(out);

    // vitest's workers are Node, so pack goes through the bun binary on PATH.
    const packed = spawnSync('bun', ['pm', 'pack', '--destination', out, '--quiet'], {
      cwd: PACKAGE,
      encoding: 'utf8',
    });

    expect(packed.status, packed.stderr).toBe(0);

    const tarball = packed.stdout.trim();
    const listed = spawnSync('tar', ['-tzf', tarball], { encoding: 'utf8' });
    const names = listed.stdout.split(/\r?\n/).map((line) => line.replaceAll('\r', ''));

    expect(names).toEqual(
      expect.arrayContaining([
        'package/migrations/meta/_journal.json',
        'package/migrations/meta/0000_snapshot.json',
        'package/migrations/meta/0001_snapshot.json',
      ]),
    );
  });
});
