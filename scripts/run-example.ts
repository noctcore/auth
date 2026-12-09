/**
 * Runs a script of one example, or of all of them at once, inside this
 * repository, with DATABASE_URL pointing at that example's own Postgres schema.
 *
 * A copied example keeps its tables in the default `public` schema. Here the
 * examples and the adapters' integration tests share one database, so each
 * example gets a schema of its own, set as the URL's `schema` parameter (the
 * Prisma CLI and the Prisma examples' `createPrisma` read it; the Drizzle
 * example's `createDatabase` puts it on the connections' search_path). A DATABASE_URL
 * that already names a schema is used as it is; an unset one becomes the
 * docker-compose.yml database.
 *
 *   bun scripts/run-example.ts all test:integration
 *   bun scripts/run-example.ts basic bench:stores --ops 20000
 *   bun scripts/run-example.ts basic --file tests/timing.ts --samples 400
 *
 * With `all`, the examples run in parallel and every output line is prefixed
 * with the example's name; the exit code is the first failure's, or 0.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

/** The Postgres schema for one example in the shared monorepo database. */
export function exampleSchema(directory: string): string {
  return directory === 'basic' ? 'example' : `example_${directory.replaceAll('-', '_')}`;
}

function loadExampleSchemas(): Record<string, string> {
  const manifest = JSON.parse(
    readFileSync(new URL('../examples/kits.json', import.meta.url), 'utf8'),
  ) as { kits: readonly { directory: string }[] };

  return Object.fromEntries(
    manifest.kits.map(({ directory }) => [directory, exampleSchema(directory)]),
  );
}

/** Each example's schema in the shared database, derived from examples/kits.json. */
export const EXAMPLE_SCHEMAS: Readonly<Record<string, string>> = loadExampleSchemas();

export type ExampleName = string;

const DEFAULT_DATABASE_URL = 'postgresql://auth:auth@localhost:5440/auth';

/** DATABASE_URL for one example: the given URL with its `schema` parameter set unless it has one. */
export function exampleDatabaseUrl(example: ExampleName, databaseUrl: string | undefined): string {
  const schema = EXAMPLE_SCHEMAS[example] ?? exampleSchema(example);
  const url = new URL(databaseUrl || DEFAULT_DATABASE_URL);

  if (!url.searchParams.get('schema')) url.searchParams.set('schema', schema);

  return url.toString();
}

function isExample(name: string): name is ExampleName {
  return Object.hasOwn(EXAMPLE_SCHEMAS, name);
}

function run(example: ExampleName, command: readonly string[], prefix: boolean): Promise<number> {
  const cwd = fileURLToPath(new URL(`../examples/${example}/`, import.meta.url));

  const env = {
    ...process.env,
    DATABASE_URL: exampleDatabaseUrl(example, process.env['DATABASE_URL']),
  };

  const child = spawn(process.execPath, command, {
    cwd,
    env,
    stdio: prefix ? ['ignore', 'pipe', 'pipe'] : 'inherit',
  });

  if (prefix) {
    for (const [stream, out] of [
      [child.stdout, process.stdout],
      [child.stderr, process.stderr],
    ] as const) {
      if (stream)
        createInterface({ input: stream }).on('line', (line) =>
          out.write(`[${example}] ${line}\n`),
        );
    }
  }

  return new Promise((resolve) => {
    child.on('error', (error) => {
      process.stderr.write(`[${example}] ${error.message}\n`);
      resolve(1);
    });

    child.on('close', (code) => resolve(code ?? 1));
  });
}

async function main(argv: readonly string[]): Promise<number> {
  const [target = '', ...rest] = argv;
  const examples = target === 'all' ? Object.keys(EXAMPLE_SCHEMAS) : [target];
  const [first = '', ...args] = rest;
  const command = first === '--file' ? args : ['run', first, ...args];

  if (!examples.every(isExample) || first === '' || command.length === 0) {
    process.stderr.write(
      `usage: bun scripts/run-example.ts <${Object.keys(EXAMPLE_SCHEMAS).join('|')}|all> <script> [args]\n` +
        '       bun scripts/run-example.ts <example> --file <file.ts> [args]\n',
    );

    return 2;
  }

  const codes = await Promise.all(
    examples.map((example) => run(example, command, examples.length > 1)),
  );

  return codes.find((code) => code !== 0) ?? 0;
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2));
