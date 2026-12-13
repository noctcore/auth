/**
 * Compares the schema files each kit under examples/ holds with the files the
 * packages ship, so a table changed in a package cannot leave a kit on the old
 * one. The check runs in the root test job (`scripts/kit-schemas.test.ts`), so
 * a package PR runs it too.
 *
 * The shipped files are the stable copy-paste paths the docs name:
 *
 * - `packages/auth-prisma/prisma/auth.prisma`: the Prisma models;
 * - `packages/auth-drizzle/migrations/*.sql` (and `migrations/down/*.sql`): the
 *   Drizzle migrations.
 *
 * The rules, because a kit extends the shipped schema with its own tables and
 * copies only the plugins it uses:
 *
 * - Prisma: every kit model or enum whose name is a shipped one's must match
 *   the shipped block line for line, ignoring comments, blank lines and
 *   spacing. A kit may add models of its own, but a model or enum named `Auth`
 *   plus a capital that the package does not ship fails (one the package
 *   renamed or dropped). A kit may leave out the models of a plugin it does
 *   not use, but not those of a store it uses: every `Prisma*Store` class named
 *   in the kit's source (and `prismaStores` and `deleteExpiredAuthRows`) needs
 *   the models that code reads and writes, which `storeModels` derives from the
 *   package source.
 * - Drizzle: a kit that depends on `@noctcore/auth-drizzle` must hold the
 *   shipped migrations, every file byte for byte (line endings aside), in some
 *   folder; a shipped `down/` file, when the kit copied one, must match too.
 *   A snapshot is compared only when the kit journal keeps that package tag,
 *   and the file compared is the kit's own index (`meta/0000_snapshot.json`
 *   for idx 0). A kit tag that is not a package tag (`0002_users`, or a
 *   renumbered `0003_foo` for a package file `0002_foo.sql`) is not compared.
 *   A shipped up file may sit under another journal tag when that tag's `.sql`
 *   file is the shipped bytes: generate the next migration, keep its snapshot
 *   and journal entry, then replace the generated SQL with the package file.
 *   The journal's `when` values are the kit's and are not compared. A copy
 *   whose name is neither the shipped name nor a journal tag, including
 *   drizzle-kit's own generated names (`0000_brave_wolf.sql`) with different
 *   bytes, does not count.
 *   A kit that generates its own migrations from the exported tables instead
 *   declares a check of its own in its package.json,
 *   `"noctcoreKit": { "migrationCheck": "<script>" }`, where `<script>` is a
 *   script of that package.json that its `test` script runs
 *   (`npm run <script>`), so the declaration names a check that runs.
 *
 * Kits are discovered by listing examples/, so a kit added later is covered
 * with no change here.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));

export const SHIPPED_PRISMA = 'packages/auth-prisma/prisma/auth.prisma';
export const SHIPPED_MIGRATIONS = 'packages/auth-drizzle/migrations';

const SKIPPED_FOLDERS = new Set(['node_modules', '.git', 'generated', 'dist', '.next']);

/** A name the package owns: `Auth` and a capital, so a kit's own `Authors` is its own. */
const SHIPPED_NAME = /^Auth[A-Z]/u;

/** The line without its `//` comment; a `//` inside a double-quoted string is kept. */
export function stripComment(line: string): string {
  let quoted = false;

  for (let i = 0; i < line.length; i++) {
    const char = line[i];

    if (char === '\\' && quoted) i++;
    else if (char === '"') quoted = !quoted;
    else if (!quoted && char === '/' && line[i + 1] === '/') return line.slice(0, i);
  }

  return line;
}

/** Each `model` (or `enum`) block of a Prisma schema, by name, as its lines with comments and spacing removed. */
export function prismaBlocks(
  schema: string,
  kind: 'model' | 'enum' = 'model',
): Map<string, string[]> {
  const blocks = new Map<string, string[]>();
  const pattern = new RegExp(`^[ \\t]*${kind}\\s+(\\w+)\\s*\\{([\\s\\S]*?)^[ \\t]*\\}`, 'gmu');

  for (const match of schema.matchAll(pattern)) {
    const lines = (match[2] ?? '')
      .split(/\r?\n/u)
      .map((line) => stripComment(line).trim().replace(/\s+/gu, ' '))
      .filter((line) => line !== '');

    blocks.set(match[1] ?? '', lines);
  }

  return blocks;
}

/** Each model of a Prisma schema, by name. */
export function prismaModels(schema: string): Map<string, string[]> {
  return prismaBlocks(schema, 'model');
}

/** Differences between a kit's Prisma models and enums and the shipped ones, empty when the kit's copies match. */
export function prismaDrift(shipped: string, kit: string): string[] {
  const problems: string[] = [];

  for (const kind of ['model', 'enum'] as const) {
    const reference = prismaBlocks(shipped, kind);

    for (const [name, lines] of prismaBlocks(kit, kind)) {
      const original = reference.get(name);

      if (original === undefined) {
        if (SHIPPED_NAME.test(name)) problems.push(`${kind} ${name} is not in the shipped schema`);

        continue;
      }

      if (original.join('\n') !== lines.join('\n')) {
        const index = original.findIndex((line, i) => line !== lines[i]);
        const at = index === -1 ? original.length : index;

        problems.push(
          `${kind} ${name} differs from the shipped one at line ${at + 1}: ` +
            `shipped "${original[at] ?? '(end)'}", kit "${lines[at] ?? '(end)'}"`,
        );
      }
    }
  }

  return problems;
}

function normalize(text: string): string {
  return text.replace(/\r\n/gu, '\n');
}

function files(folder: string, ...extensions: string[]): string[] {
  if (!existsSync(folder)) return [];

  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);

    if (entry.isDirectory())
      return SKIPPED_FOLDERS.has(entry.name) ? [] : files(path, ...extensions);

    return extensions.some((extension) => entry.name.endsWith(extension)) ? [path] : [];
  });
}

/** The text of the interface `name` in `source`, with the doc comment above it. */
function interfaceBlock(source: string, name: string): string {
  const at = source.indexOf(`export interface ${name} `);

  if (at === -1) return '';

  const from = source.lastIndexOf('\n}\n', at);
  const to = source.indexOf('\n}\n', at);

  return source.slice(from === -1 ? 0 : from, to === -1 ? source.length : to);
}

/**
 * The shipped models each store class and cleanup helper of auth-prisma reads
 * and writes, derived from its source: the models its file names (raw SQL
 * tables, `AuthToken`) and the `prisma.auth*` delegates of the delegates
 * interface its constructor takes.
 */
export function storeModels(root: string = ROOT): Map<string, string[]> {
  const folder = join(root, 'packages/auth-prisma/src');
  const shipped = new Set(prismaModels(readFileSync(join(root, SHIPPED_PRISMA), 'utf8')).keys());
  const delegates = readFileSync(join(folder, 'delegates.ts'), 'utf8');
  const stores = new Map<string, string[]>();

  for (const file of files(folder, '.ts')) {
    const text = readFileSync(file, 'utf8');

    const store =
      /export class (Prisma\w+Store)\b/u.exec(text)?.[1] ??
      /export (?:async )?function (deleteExpiredAuthRows)\b/u.exec(text)?.[1];

    if (store === undefined) continue;

    const names = new Set(text.match(/\bAuth[A-Z]\w*/gu));
    const delegate = /constructor\(private readonly \w+: (\w+)/u.exec(text)?.[1];

    for (const found of interfaceBlock(delegates, delegate ?? '').matchAll(
      /prisma\.(auth[A-Z]\w*)/gu,
    ))
      names.add((found[1] ?? '').replace(/^a/u, 'A'));

    stores.set(store, [...names].filter((name) => shipped.has(name)).sort());
  }

  return stores;
}

const CLEANUP_TABLE_MODELS: Readonly<Record<string, string>> = {
  sessions: 'AuthSession',
  counters: 'AuthCounter',
};

/** The argument text inside each `name(...)` call in `source`, skipping strings and comments. */
function callArguments(source: string, name: string): string[] {
  const calls: string[] = [];
  const pattern = new RegExp(`\\b${name}\\s*\\(`, 'gu');

  for (const match of source.matchAll(pattern)) {
    const start = match.index + match[0].length;
    let depth = 1;
    let quote: string | undefined;
    let comment: 'line' | 'block' | undefined;
    let end = -1;

    for (let i = start; i < source.length; i++) {
      const char = source[i];
      const next = source[i + 1];

      if (comment === 'line') {
        if (char === '\n') comment = undefined;

        continue;
      }

      if (comment === 'block') {
        if (char === '*' && next === '/') {
          comment = undefined;
          i++;
        }

        continue;
      }

      if (quote !== undefined) {
        if (char === '\\') i++;
        else if (char === quote) quote = undefined;

        continue;
      }

      if (char === '/' && next === '/') {
        comment = 'line';
        i++;
      } else if (char === '/' && next === '*') {
        comment = 'block';
        i++;
      } else if (char === "'" || char === '"' || char === '`') {
        quote = char;
      } else if (char === '(') {
        depth++;
      } else if (char === ')') {
        depth--;

        if (depth === 0) {
          end = i;
          break;
        }
      }
    }

    calls.push(end === -1 ? source.slice(start) : source.slice(start, end));
  }

  return calls;
}

/** The models `deleteExpiredAuthRows` needs in `source`, respecting literal `tables` options. */
function cleanupModels(source: string, allModels: readonly string[]): string[] {
  if (!/\bdeleteExpiredAuthRows\b/u.test(source) || allModels.length === 0) return [];

  const calls = callArguments(source, 'deleteExpiredAuthRows');

  if (calls.length === 0) return [...allModels];

  const needed = new Set<string>();

  for (const args of calls) {
    if (!/\btables\s*:/u.test(args)) {
      for (const model of allModels) needed.add(model);

      continue;
    }

    const list = /\btables\s*:\s*\[([^\]]*)\]/u.exec(args)?.[1];

    if (list === undefined) {
      for (const model of allModels) needed.add(model);

      continue;
    }

    const items = list
      .split(',')
      .map((item) => item.trim())
      .filter((item) => item !== '');

    let dynamic = false;
    const callModels: string[] = [];

    for (const item of items) {
      const table = /^['"](sessions|counters)['"]$/u.exec(item)?.[1];
      const model = table === undefined ? undefined : CLEANUP_TABLE_MODELS[table];

      if (model === undefined) {
        dynamic = true;
        break;
      }

      if (allModels.includes(model)) callModels.push(model);
    }

    for (const model of dynamic ? allModels : callModels) needed.add(model);
  }

  return [...needed].sort();
}

/** What a kit's source uses without the model it needs, one line per store and missing model. */
export function missingStoreModels(
  stores: ReadonlyMap<string, readonly string[]>,
  source: string,
  kitModels: ReadonlySet<string>,
): string[] {
  const used = new Map<string, readonly string[]>();

  for (const store of source.match(/\bPrisma\w+Store\b/gu) ?? [])
    used.set(store, stores.get(store) ?? []);

  if (/\bprismaStores\b/u.test(source))
    used.set('PrismaTokenStore', stores.get('PrismaTokenStore') ?? []);

  const cleanup = cleanupModels(source, stores.get('deleteExpiredAuthRows') ?? []);

  if (cleanup.length > 0) used.set('deleteExpiredAuthRows', cleanup);

  return [...used.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .flatMap(([store, models]) =>
      models
        .filter((model) => !kitModels.has(model))
        .map((model) => `${store} is used but model ${model} is not in the kit's schema`),
    );
}

/** The shipped `.sql` files as `path inside migrations/ -> text`, e.g. `down/0000_auth_tables.down.sql`. */
export function shippedMigrations(root: string = ROOT): Map<string, string> {
  const folder = join(root, SHIPPED_MIGRATIONS);

  return new Map(
    files(folder, '.sql').map((path) => [
      relative(folder, path).replaceAll('\\', '/'),
      normalize(readFileSync(path, 'utf8')),
    ]),
  );
}

/**
 * The shipped drizzle-kit snapshots as `path inside migrations/ -> text`
 * (`meta/0000_snapshot.json`). The journal is left out: a kit extends it.
 */
export function shippedSnapshots(root: string = ROOT): Map<string, string> {
  const migrations = join(root, SHIPPED_MIGRATIONS);

  return new Map(
    files(join(migrations, 'meta'), '.json')
      .filter((path) => basename(path) !== '_journal.json')
      .map((path) => [
        relative(migrations, path).replaceAll('\\', '/'),
        normalize(readFileSync(path, 'utf8')),
      ]),
  );
}

/** One drizzle-kit journal entry the snapshot check can match on. */
interface SnapshotTag {
  idx: number;
  tag: string;
}

function record(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;

  return value as Record<string, unknown>;
}

/** Journal entries with a numeric `idx` and a string `tag`, or undefined when the file is not a journal. */
function snapshotTags(value: unknown): SnapshotTag[] | undefined {
  const raw = record(value)?.['entries'];

  if (!Array.isArray(raw)) return undefined;

  const tags: SnapshotTag[] = [];

  for (const entry of raw as unknown[]) {
    const row = record(entry);
    const idx = row?.['idx'];
    const tag = row?.['tag'];

    if (typeof idx !== 'number' || typeof tag !== 'string') return undefined;

    tags.push({ idx, tag });
  }

  return tags;
}

/**
 * The shipped snapshots as `journal tag -> text`. The bytes come from the
 * package journal's own index. A kit then looks up the same tag at its index.
 */
export function shippedSnapshotByTag(root: string = ROOT): Map<string, string> {
  const snapshots = shippedSnapshots(root);
  const journalPath = join(root, SHIPPED_MIGRATIONS, 'meta', '_journal.json');
  const tags = snapshotTags(JSON.parse(readFileSync(journalPath, 'utf8')) as unknown);

  if (tags === undefined) {
    throw new Error(`${SHIPPED_MIGRATIONS}/meta/_journal.json is not a drizzle-kit journal`);
  }

  const byTag = new Map<string, string>();

  for (const { idx, tag } of tags) {
    const name = `meta/${String(idx).padStart(4, '0')}_snapshot.json`;
    const text = snapshots.get(name);

    if (text === undefined) throw new Error(`${SHIPPED_MIGRATIONS}/${name} is missing for ${tag}`);

    byTag.set(tag, text);
  }

  return byTag;
}

/**
 * The tags in a kit journal, or undefined when the file is missing or not a journal.
 * Used to accept a shipped up file copied under a different tag.
 */
function journalTags(folder: string): string[] | undefined {
  const journalPath = join(folder, 'meta', '_journal.json');

  if (!existsSync(journalPath)) return undefined;

  try {
    return snapshotTags(JSON.parse(readFileSync(journalPath, 'utf8')) as unknown)?.map(
      (entry) => entry.tag,
    );
  } catch {
    return undefined;
  }
}

/**
 * True when `text` is the body of a journal tag's `.sql` file and that file is
 * not itself a shipped up name. A renumbered package migration is that case.
 */
function copiedUnderAnotherTag(
  folder: string,
  shippedName: string,
  text: string,
  tags: readonly string[] | undefined,
  shippedUp: ReadonlySet<string>,
): boolean {
  if (tags === undefined) return false;

  for (const tag of tags) {
    if (!/^[A-Za-z0-9_-]+$/u.test(tag)) continue;

    const name = `${tag}.sql`;

    if (name === shippedName || shippedUp.has(name)) continue;

    const path = join(folder, name);

    if (!existsSync(path)) continue;

    if (normalize(readFileSync(path, 'utf8')) === text) return true;
  }

  return false;
}

/**
 * Differences between the shipped migrations and the copies in a kit's folders,
 * empty when every copy matches. With `required`, a kit that holds no copy at
 * all (no folder with a shipped file name) fails too. A missing up file is
 * accepted when some other journal tag's `.sql` file is those exact bytes.
 * `snapshots` is `journal tag -> snapshot text`: a kit entry is compared only
 * when it uses that same tag. An empty map skips the journal.
 */
export function migrationDrift(
  shipped: ReadonlyMap<string, string>,
  kitRoot: string,
  kitSqlFiles: readonly string[],
  required = false,
  snapshots: ReadonlyMap<string, string> = new Map(),
): string[] {
  const problems: string[] = [];
  const up = [...shipped.keys()].filter((name) => !name.includes('/'));
  const folders = new Set<string>();

  for (const file of kitSqlFiles) {
    if (up.includes(basename(file))) folders.add(dirname(file));
  }

  if (required && folders.size === 0)
    problems.push(
      `depends on @noctcore/auth-drizzle but holds no copy of the shipped migrations (${up.join(', ')}): ` +
        `copy ${SHIPPED_MIGRATIONS}/ into the kit, or declare a check of its own ` +
        `("noctcoreKit": { "migrationCheck": "<script>" } in package.json, run by the test script)`,
    );

  for (const folder of folders) {
    const shownFolder = relative(kitRoot, folder).replaceAll('\\', '/') || '.';
    const sqlTags = journalTags(folder);
    const shippedUp = new Set(up);

    for (const [name, text] of shipped) {
      const path = join(folder, name);
      const shown = `${shownFolder}/${name}`;

      if (!existsSync(path)) {
        // A down file is optional. An up file may live under another journal tag.
        if (!name.includes('/') && !copiedUnderAnotherTag(folder, name, text, sqlTags, shippedUp)) {
          problems.push(`${shown} is missing`);
        }
      } else if (normalize(readFileSync(path, 'utf8')) !== text) {
        problems.push(`${shown} differs from ${SHIPPED_MIGRATIONS}/${name}`);
      }
    }

    if (snapshots.size === 0) continue;

    const journalPath = join(folder, 'meta', '_journal.json');
    const shownJournal = `${shownFolder}/meta/_journal.json`;

    if (!existsSync(journalPath)) {
      problems.push(`${shownJournal} is missing`);
      continue;
    }

    let parsed: unknown;

    try {
      parsed = JSON.parse(readFileSync(journalPath, 'utf8')) as unknown;
    } catch {
      parsed = undefined;
    }

    const tags = snapshotTags(parsed);

    if (tags === undefined) {
      problems.push(`${shownJournal} is not a drizzle-kit journal`);
      continue;
    }

    for (const { idx, tag } of tags) {
      const text = snapshots.get(tag);

      if (text === undefined) continue;

      const name = `meta/${String(idx).padStart(4, '0')}_snapshot.json`;
      const path = join(folder, name);
      const shown = `${shownFolder}/${name}`;

      if (!existsSync(path)) problems.push(`${shown} is missing`);
      else if (normalize(readFileSync(path, 'utf8')) !== text) {
        problems.push(`${shown} differs from the shipped snapshot for ${tag}`);
      }
    }
  }

  return problems;
}

interface KitManifest {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  scripts?: Record<string, string>;
  noctcoreKit?: { migrationCheck?: unknown };
}

/** The script a kit declares as its own migration check, when it names one that its `test` script runs. */
export function declaredMigrationCheck(manifest: KitManifest): {
  script?: string;
  problem?: string;
} {
  const declared = manifest.noctcoreKit?.migrationCheck;
  const scripts = manifest.scripts ?? {};

  if (declared === undefined) return {};

  if (typeof declared !== 'string' || scripts[declared] === undefined)
    return {
      problem: `noctcoreKit.migrationCheck names ${JSON.stringify(declared)}, which is not a script`,
    };

  const escaped = declared.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');

  if (!new RegExp(`\\bnpm run ${escaped}(?![\\w:./-])`, 'u').test(scripts['test'] ?? ''))
    return { problem: `noctcoreKit.migrationCheck "${declared}" is not run by the test script` };

  return { script: declared };
}

/** The kit folders under examples/. */
export function kitFolders(root: string = ROOT): string[] {
  const examples = join(root, 'examples');

  return readdirSync(examples)
    .map((name) => join(examples, name))
    .filter((path) => statSync(path).isDirectory())
    .sort();
}

/** Every drift problem of one kit, each prefixed with the file it is in. */
export function kitDrift(kitRoot: string, root: string = ROOT): string[] {
  const shippedSchema = readFileSync(join(root, SHIPPED_PRISMA), 'utf8');
  const problems: string[] = [];
  const manifestPath = join(kitRoot, 'package.json');

  const manifest: KitManifest = existsSync(manifestPath)
    ? (JSON.parse(readFileSync(manifestPath, 'utf8')) as KitManifest)
    : {};

  const depends = (name: string): boolean =>
    name in
    {
      ...manifest.optionalDependencies,
      ...manifest.peerDependencies,
      ...manifest.devDependencies,
      ...manifest.dependencies,
    };

  const kitModels = new Set<string>();

  for (const path of files(kitRoot, '.prisma')) {
    const text = readFileSync(path, 'utf8');

    for (const name of prismaModels(text).keys()) kitModels.add(name);

    for (const problem of prismaDrift(shippedSchema, text))
      problems.push(`${relative(kitRoot, path)}: ${problem}`);
  }

  if (depends('@noctcore/auth-prisma')) {
    const source = files(kitRoot, '.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs')
      .map((path) => readFileSync(path, 'utf8'))
      .join('\n');

    problems.push(...missingStoreModels(storeModels(root), source, kitModels));
  }

  const declared = declaredMigrationCheck(manifest);

  if (declared.problem !== undefined) problems.push(declared.problem);

  problems.push(
    ...migrationDrift(
      shippedMigrations(root),
      kitRoot,
      files(kitRoot, '.sql'),
      depends('@noctcore/auth-drizzle') && declared.script === undefined,
      shippedSnapshotByTag(root),
    ),
  );

  return problems;
}
