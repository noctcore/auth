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
 * - Prisma: every kit model whose name is a shipped model's must match the
 *   shipped model line for line, ignoring comments, blank lines and spacing.
 *   A kit may leave a shipped model out (a plugin it does not use) and may add
 *   models of its own, but a model named `Auth*` that the package does not ship
 *   fails (a model the package renamed or dropped), and a kit that depends on
 *   `@noctcore/auth-prisma` must hold `AuthToken`, which every app needs.
 * - Drizzle: a folder in a kit that holds any shipped migration file must hold
 *   every shipped migration, byte for byte (line endings aside), and a shipped
 *   `down/` file, when the kit copied one, must match too. A kit that only
 *   exports the package's tables and lets drizzle-kit generate its migrations
 *   copies no shipped file, so there is nothing to compare.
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

/** Each model of a Prisma schema, by name, as its field and attribute lines with comments and spacing removed. */
export function prismaModels(schema: string): Map<string, string[]> {
  const models = new Map<string, string[]>();

  for (const match of schema.matchAll(/^model\s+(\w+)\s*\{([\s\S]*?)^\}/gmu)) {
    const lines = (match[2] ?? '')
      .split(/\r?\n/u)
      .map((line) =>
        line
          .replace(/\s*\/\/.*$/u, '')
          .trim()
          .replace(/\s+/gu, ' '),
      )
      .filter((line) => line !== '');

    models.set(match[1] ?? '', lines);
  }

  return models;
}

/** Differences between a kit's Prisma models and the shipped ones, empty when the kit's copies match. */
export function prismaDrift(shipped: string, kit: string): string[] {
  const reference = prismaModels(shipped);
  const problems: string[] = [];

  for (const [name, lines] of prismaModels(kit)) {
    const original = reference.get(name);

    if (original === undefined) {
      if (name.startsWith('Auth')) problems.push(`model ${name} is not in the shipped schema`);

      continue;
    }

    if (original.join('\n') !== lines.join('\n')) {
      const index = original.findIndex((line, i) => line !== lines[i]);
      const at = index === -1 ? original.length : index;

      problems.push(
        `model ${name} differs from the shipped one at line ${at + 1}: ` +
          `shipped "${original[at] ?? '(end)'}", kit "${lines[at] ?? '(end)'}"`,
      );
    }
  }

  return problems;
}

function normalize(text: string): string {
  return text.replace(/\r\n/gu, '\n');
}

function files(folder: string, extension: string): string[] {
  if (!existsSync(folder)) return [];

  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);

    if (entry.isDirectory()) return SKIPPED_FOLDERS.has(entry.name) ? [] : files(path, extension);

    return entry.name.endsWith(extension) ? [path] : [];
  });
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

/** Differences between the shipped migrations and the copies in a kit's folders, empty when every copy matches. */
export function migrationDrift(
  shipped: ReadonlyMap<string, string>,
  kitRoot: string,
  kitSqlFiles: readonly string[],
): string[] {
  const problems: string[] = [];
  const up = [...shipped.keys()].filter((name) => !name.includes('/'));
  const folders = new Set<string>();

  for (const file of kitSqlFiles) {
    if (up.includes(basename(file))) folders.add(dirname(file));
  }

  for (const folder of folders) {
    const shownFolder = relative(kitRoot, folder).replaceAll('\\', '/') || '.';

    for (const [name, text] of shipped) {
      const path = join(folder, name);
      const shown = `${shownFolder}/${name}`;

      if (!existsSync(path)) {
        // A down file is optional in a kit; an up migration is not.
        if (!name.includes('/')) problems.push(`${shown} is missing`);
      } else if (normalize(readFileSync(path, 'utf8')) !== text) {
        problems.push(`${shown} differs from ${SHIPPED_MIGRATIONS}/${name}`);
      }
    }
  }

  return problems;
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

  const manifest = existsSync(manifestPath)
    ? (JSON.parse(readFileSync(manifestPath, 'utf8')) as {
        dependencies?: Record<string, string>;
      })
    : {};

  const kitModels = new Set<string>();

  for (const path of files(kitRoot, '.prisma')) {
    const text = readFileSync(path, 'utf8');

    for (const name of prismaModels(text).keys()) kitModels.add(name);

    for (const problem of prismaDrift(shippedSchema, text))
      problems.push(`${relative(kitRoot, path)}: ${problem}`);
  }

  if ('@noctcore/auth-prisma' in (manifest.dependencies ?? {}) && !kitModels.has('AuthToken'))
    problems.push('depends on @noctcore/auth-prisma but no .prisma file holds the AuthToken model');

  problems.push(...migrationDrift(shippedMigrations(root), kitRoot, files(kitRoot, '.sql')));

  return problems;
}
