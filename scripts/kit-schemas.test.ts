import { describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  kitDrift,
  kitFolders,
  migrationDrift,
  prismaDrift,
  prismaModels,
  SHIPPED_PRISMA,
  shippedMigrations,
} from './kit-schemas.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const shipped = readFileSync(join(ROOT, SHIPPED_PRISMA), 'utf8');

const TOKEN = `model AuthToken {
  id        String   @id @default(cuid())
  purpose   String
  @@index([purpose])
}`;

describe('the kits hold the schema the packages ship', () => {
  const kits = kitFolders(ROOT);

  test('kits are discovered from examples/', () => {
    expect(kits.length).toBeGreaterThanOrEqual(3);
  });

  // One test per kit, so a kit added later (a Drizzle kit) is covered with no edit here.
  for (const kit of kits) {
    test(`examples/${relative(join(ROOT, 'examples'), kit)}`, () => {
      expect(kitDrift(kit, ROOT)).toEqual([]);
    });
  }
});

describe('prismaDrift', () => {
  test('ignores comments, blank lines and spacing', () => {
    const kit = `// copied
model AuthToken {
  id String @id @default(cuid()) // the id

  purpose   String
  @@index([purpose])
}`;

    expect(prismaDrift(TOKEN, kit)).toEqual([]);
  });

  test('allows models of the kit and leaves out shipped ones', () => {
    expect(prismaDrift(TOKEN, 'model User {\n  id String @id\n}')).toEqual([]);
  });

  test('fails on a changed column', () => {
    const kit = TOKEN.replace('purpose   String', 'purpose   String?');

    const problems = prismaDrift(TOKEN, kit);

    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('model AuthToken differs from the shipped one at line 2');
  });

  test('fails on an added or removed column or index', () => {
    expect(prismaDrift(TOKEN, TOKEN.replace('  @@index([purpose])\n', ''))).toHaveLength(1);

    expect(
      prismaDrift(TOKEN, TOKEN.replace('  @@index', '  extra String\n  @@index')),
    ).toHaveLength(1);
  });

  test('fails on an Auth model the package does not ship', () => {
    expect(prismaDrift(TOKEN, 'model AuthGone {\n  id String @id\n}')).toEqual([
      'model AuthGone is not in the shipped schema',
    ]);
  });

  test('the shipped file parses to its models', () => {
    expect(prismaModels(shipped).has('AuthToken')).toBe(true);
  });
});

describe('migrationDrift', () => {
  const up = new Map([
    ['0000_a.sql', 'one\n'],
    ['0001_b.sql', 'two\n'],
    ['down/0000_a.down.sql', 'undo\n'],
  ]);

  function kit(files: Record<string, string>, run: (dir: string, found: string[]) => void): void {
    const dir = mkdtempSync(join(tmpdir(), 'kit-schemas-'));

    try {
      for (const [name, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, name)), { recursive: true });
        writeFileSync(join(dir, name), text);
      }

      run(
        dir,
        Object.keys(files)
          .filter((name) => name.endsWith('.sql'))
          .map((name) => join(dir, name)),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  test('passes on verbatim copies, with or without down files, and on CRLF', () => {
    kit({ 'drizzle/0000_a.sql': 'one\r\n', 'drizzle/0001_b.sql': 'two\n' }, (dir, found) => {
      expect(migrationDrift(up, dir, found)).toEqual([]);
    });
  });

  test('passes for a kit that copies no shipped file', () => {
    kit({ 'drizzle/0000_mine.sql': 'x' }, (dir, found) => {
      expect(migrationDrift(up, dir, found)).toEqual([]);
    });
  });

  test('fails on a changed, a missing and a changed down file', () => {
    kit(
      { 'drizzle/0000_a.sql': 'changed\n', 'drizzle/down/0000_a.down.sql': 'other\n' },
      (dir, found) => {
        expect(migrationDrift(up, dir, found)).toEqual([
          'drizzle/0000_a.sql differs from packages/auth-drizzle/migrations/0000_a.sql',
          'drizzle/0001_b.sql is missing',
          'drizzle/down/0000_a.down.sql differs from packages/auth-drizzle/migrations/down/0000_a.down.sql',
        ]);
      },
    );
  });

  test('the shipped migrations are found', () => {
    expect([...shippedMigrations(ROOT).keys()]).toContain('0000_auth_tables.sql');
  });
});
