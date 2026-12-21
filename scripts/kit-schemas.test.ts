import { describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  declaredMigrationCheck,
  kitDrift,
  kitFolders,
  migrationDrift,
  missingStoreModels,
  prismaDrift,
  prismaModels,
  SHIPPED_PRISMA,
  stripComment,
  shippedMigrations,
  shippedSnapshotByTag,
  shippedSnapshots,
  storeModels,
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

  // One test per kit, so a kit added later is checked with no edit here: a Drizzle kit must hold
  // the shipped migrations or declare a check of its own (see kit-schemas.ts).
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

  test('the shipped snapshots are found, and the journal is not one of them', () => {
    const names = [...shippedSnapshots(ROOT).keys()];

    expect(names).toContain('meta/0000_snapshot.json');
    expect(names).toContain('meta/0001_snapshot.json');
    expect(names.some((name) => name.endsWith('_journal.json'))).toBe(false);
  });

  test('shipped snapshots are keyed by the package journal tag', () => {
    const byTag = shippedSnapshotByTag(ROOT);

    expect(byTag.has('0000_auth_tables')).toBe(true);
    expect(byTag.has('0001_provider_accounts')).toBe(true);

    expect(byTag.get('0000_auth_tables')).toBe(
      shippedSnapshots(ROOT).get('meta/0000_snapshot.json'),
    );
  });

  test('a copy of the SQL compares snapshots by journal tag, at the kit index', () => {
    const snapshots = new Map([
      ['0000_auth_tables', '{ "zero": true }\n'],
      ['0001_provider_accounts', '{ "one": true }\n'],
      ['0002_extra', '{ "package-two": true }\n'],
    ]);

    const journal = (entries: { idx: number; tag: string }[]): string =>
      `${JSON.stringify({ version: '7', dialect: 'postgresql', entries })}\n`;

    kit({ 'drizzle/0000_a.sql': 'one\n', 'drizzle/0001_b.sql': 'two\n' }, (dir, found) => {
      expect(migrationDrift(up, dir, found, false, snapshots)).toEqual([
        'drizzle/meta/_journal.json is missing',
      ]);
    });

    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/meta/_journal.json': 'not json',
      },
      (dir, found) => {
        expect(migrationDrift(up, dir, found, false, snapshots)).toEqual([
          'drizzle/meta/_journal.json is not a drizzle-kit journal',
        ]);
      },
    );

    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/meta/_journal.json': journal([
          { idx: 0, tag: '0000_auth_tables' },
          { idx: 1, tag: '0001_provider_accounts' },
        ]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
        'drizzle/meta/0001_snapshot.json': '{ "changed": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(up, dir, found, false, snapshots)).toEqual([
          'drizzle/meta/0001_snapshot.json differs from the shipped snapshot for 0001_provider_accounts',
        ]);
      },
    );

    // A simulated package 0002 shares the kit's snapshot index. The kit tag
    // 0002_users is not a package tag, so its file is not compared, and the
    // package tag 0002_extra is not required because the journal does not list it.
    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/meta/_journal.json': journal([
          { idx: 0, tag: '0000_auth_tables' },
          { idx: 1, tag: '0001_provider_accounts' },
          { idx: 2, tag: '0002_users' },
        ]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
        'drizzle/meta/0001_snapshot.json': '{ "one": true }\n',
        'drizzle/meta/0002_snapshot.json': '{ "users": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(up, dir, found, false, snapshots)).toEqual([]);
      },
    );

    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/meta/_journal.json': journal([{ idx: 3, tag: '0000_auth_tables' }]),
        'drizzle/meta/0000_snapshot.json': '{ "not this file": true }\n',
        'drizzle/meta/0003_snapshot.json': '{ "zero": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(up, dir, found, false, snapshots)).toEqual([]);
      },
    );

    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/meta/_journal.json': journal([{ idx: 3, tag: '0000_auth_tables' }]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(up, dir, found, false, snapshots)).toEqual([
          'drizzle/meta/0003_snapshot.json is missing',
        ]);
      },
    );
  });

  test('a required kit with no copy fails closed, whatever its own migrations are called', () => {
    kit({ 'drizzle/0000_brave_wolf.sql': 'x' }, (dir, found) => {
      const problems = migrationDrift(up, dir, found, true);

      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain('holds no copy of the shipped migrations');
      expect(problems[0]).toContain('migrationCheck');
    });
  });

  test('a renumbered copy of the shipped files does not count', () => {
    kit({ 'drizzle/0003_a.sql': 'one\n', 'drizzle/0004_b.sql': 'two\n' }, (dir, found) => {
      expect(migrationDrift(up, dir, found, true)).toHaveLength(1);
    });
  });

  test('a required kit with verbatim copies passes', () => {
    kit({ 'drizzle/0000_a.sql': 'one\n', 'drizzle/0001_b.sql': 'two\n' }, (dir, found) => {
      expect(migrationDrift(up, dir, found, true)).toEqual([]);
    });
  });

  test('a later shipped file may live under the kits next journal tag', () => {
    const later = new Map([
      ['0000_a.sql', 'one\n'],
      ['0001_b.sql', 'two\n'],
      ['0002_foo.sql', 'create foo\n'],
    ]);

    const snapshots = new Map([
      ['0000_a', '{ "zero": true }\n'],
      ['0001_b', '{ "one": true }\n'],
      ['0002_foo', '{ "package foo, no users": true }\n'],
    ]);

    const journal = (entries: { idx: number; tag: string }[]): string =>
      `${JSON.stringify({ version: '7', dialect: 'postgresql', entries })}\n`;

    // The Nest layout after a package 0002: 0002 stays the kit's users migration,
    // and the package SQL lives at the next number. Its snapshot is regenerated
    // (it knows about users) and is not the package snapshot.
    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/0002_users.sql': 'create users\n',
        'drizzle/0003_foo.sql': 'create foo\r\n',
        'drizzle/meta/_journal.json': journal([
          { idx: 0, tag: '0000_a' },
          { idx: 1, tag: '0001_b' },
          { idx: 2, tag: '0002_users' },
          { idx: 3, tag: '0003_foo' },
        ]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
        'drizzle/meta/0001_snapshot.json': '{ "one": true }\n',
        'drizzle/meta/0002_snapshot.json': '{ "users": true }\n',
        'drizzle/meta/0003_snapshot.json': '{ "foo and users": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(later, dir, found, true, snapshots)).toEqual([]);
      },
    );

    // The same bytes in a file the journal does not name still do not count.
    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/0003_foo.sql': 'create foo\n',
        'drizzle/meta/_journal.json': journal([
          { idx: 0, tag: '0000_a' },
          { idx: 1, tag: '0001_b' },
        ]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
        'drizzle/meta/0001_snapshot.json': '{ "one": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(later, dir, found, true, snapshots)).toEqual([
          'drizzle/0002_foo.sql is missing',
        ]);
      },
    );

    // One byte off the package file, even under the journal tag, is not a copy.
    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/0003_foo.sql': 'create fop\n',
        'drizzle/meta/_journal.json': journal([
          { idx: 0, tag: '0000_a' },
          { idx: 1, tag: '0001_b' },
          { idx: 3, tag: '0003_foo' },
        ]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
        'drizzle/meta/0001_snapshot.json': '{ "one": true }\n',
        'drizzle/meta/0003_snapshot.json': '{ "foo and users": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(later, dir, found, true, snapshots)).toEqual([
          'drizzle/0002_foo.sql is missing',
        ]);
      },
    );

    // 0002_foo.sql has the same bytes as the shipped 0000_a.sql. Only the guard
    // that skips shipped names stops that file from standing in for 0002.
    const sameAsShipped = new Map([
      ['0000_a.sql', 'one\n'],
      ['0001_b.sql', 'two\n'],
      ['0002_foo.sql', 'one\n'],
    ]);

    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/meta/_journal.json': journal([
          { idx: 0, tag: '0000_a' },
          { idx: 1, tag: '0001_b' },
        ]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
        'drizzle/meta/0001_snapshot.json': '{ "one": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(sameAsShipped, dir, found, true, snapshots)).toEqual([
          'drizzle/0002_foo.sql is missing',
        ]);
      },
    );

    // Keeping the package tag at the kit's next index still compares that snapshot.
    kit(
      {
        'drizzle/0000_a.sql': 'one\n',
        'drizzle/0001_b.sql': 'two\n',
        'drizzle/0002_foo.sql': 'create foo\n',
        'drizzle/meta/_journal.json': journal([
          { idx: 0, tag: '0000_a' },
          { idx: 1, tag: '0001_b' },
          { idx: 3, tag: '0002_foo' },
        ]),
        'drizzle/meta/0000_snapshot.json': '{ "zero": true }\n',
        'drizzle/meta/0001_snapshot.json': '{ "one": true }\n',
        'drizzle/meta/0003_snapshot.json': '{ "foo and users": true }\n',
      },
      (dir, found) => {
        expect(migrationDrift(later, dir, found, true, snapshots)).toEqual([
          'drizzle/meta/0003_snapshot.json differs from the shipped snapshot for 0002_foo',
        ]);
      },
    );
  });
});

describe('declaredMigrationCheck', () => {
  test('accepts a script that the test script runs', () => {
    expect(
      declaredMigrationCheck({
        noctcoreKit: { migrationCheck: 'check:migrations' },
        scripts: { 'check:migrations': 'bun check.ts', test: 'npm run check:migrations && vitest' },
      }),
    ).toEqual({ script: 'check:migrations' });
  });

  test('refuses a bare flag, a missing script and a script nothing runs', () => {
    expect(declaredMigrationCheck({ noctcoreKit: { migrationCheck: true } }).problem).toContain(
      'not a script',
    );

    expect(
      declaredMigrationCheck({ noctcoreKit: { migrationCheck: 'x' }, scripts: { test: 'vitest' } })
        .problem,
    ).toContain('not a script');

    expect(
      declaredMigrationCheck({
        noctcoreKit: { migrationCheck: 'x' },
        scripts: { x: 'true', test: 'vitest' },
      }).problem,
    ).toContain('not run by the test script');
  });

  test('refuses a script name that only shares a prefix across ., /, : or -', () => {
    for (const testScript of [
      'npm run x.fast && vitest',
      'npm run x/y && vitest',
      'npm run x:fast',
      'npm run x-fast',
      'npm run x_fast',
    ]) {
      expect(
        declaredMigrationCheck({
          noctcoreKit: { migrationCheck: 'x' },
          scripts: { x: 'true', test: testScript },
        }).problem,
      ).toContain('not run by the test script');
    }
  });

  test('declares nothing by default', () => {
    expect(declaredMigrationCheck({})).toEqual({});
  });
});

describe('kitDrift on a Drizzle kit', () => {
  function drizzleKit(
    manifest: Record<string, unknown>,
    sql: Record<string, string>,
    run: (dir: string) => void,
  ): void {
    const dir = mkdtempSync(join(tmpdir(), 'kit-drizzle-'));

    try {
      writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest));

      for (const [name, text] of Object.entries(sql)) {
        mkdirSync(dirname(join(dir, name)), { recursive: true });
        writeFileSync(join(dir, name), text);
      }

      run(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  const depends = { dependencies: { '@noctcore/auth-drizzle': '^1.0.0' } };

  const copies: Record<string, string> = {
    ...Object.fromEntries(
      [...shippedMigrations(ROOT)].map(([name, text]): [string, string] => [
        `drizzle/${name}`,
        text,
      ]),
    ),
    ...Object.fromEntries(
      [...shippedSnapshots(ROOT)].map(([name, text]): [string, string] => [
        `drizzle/${name}`,
        text,
      ]),
    ),
    'drizzle/meta/_journal.json': readFileSync(
      join(ROOT, 'packages/auth-drizzle/migrations/meta/_journal.json'),
      'utf8',
    ),
  };

  test('fails a kit that only generates its own migrations', () => {
    drizzleKit(depends, { 'drizzle/0000_brave_wolf.sql': 'x' }, (dir) => {
      const problems = kitDrift(dir, ROOT);

      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain('holds no copy of the shipped migrations');
    });
  });

  test('passes a kit that holds the shipped migrations, and fails one that edited a file', () => {
    drizzleKit(depends, copies, (dir) => expect(kitDrift(dir, ROOT)).toEqual([]));

    const edited = { ...copies, 'drizzle/0000_auth_tables.sql': 'edited' };

    drizzleKit(depends, edited, (dir) => expect(kitDrift(dir, ROOT)).toHaveLength(1));
  });

  test('passes a kit that declares a check its test script runs, fails a bare flag', () => {
    const own = {
      ...depends,
      noctcoreKit: { migrationCheck: 'check:db' },
      scripts: { 'check:db': 'true', test: 'npm run check:db' },
    };

    drizzleKit(own, {}, (dir) => expect(kitDrift(dir, ROOT)).toEqual([]));

    drizzleKit({ ...own, scripts: { 'check:db': 'true', test: 'vitest' } }, {}, (dir) => {
      const problems = kitDrift(dir, ROOT);

      expect(problems).toHaveLength(2);
      expect(problems[0]).toContain('not run by the test script');
      expect(problems[1]).toContain('holds no copy');
    });
  });

  test('does not apply to a kit that does not depend on the package', () => {
    drizzleKit({ dependencies: {} }, {}, (dir) => expect(kitDrift(dir, ROOT)).toEqual([]));
  });

  test('reads peerDependencies and optionalDependencies too', () => {
    for (const field of ['peerDependencies', 'optionalDependencies'] as const) {
      drizzleKit({ [field]: { '@noctcore/auth-drizzle': '^1.0.0' } }, {}, (dir) => {
        expect(kitDrift(dir, ROOT)[0]).toContain('holds no copy of the shipped migrations');
      });
    }
  });
});

describe('kitDrift on a Prisma kit', () => {
  function prismaKit(
    manifest: Record<string, unknown>,
    kitFiles: Record<string, string>,
    run: (dir: string) => void,
  ): void {
    const dir = mkdtempSync(join(tmpdir(), 'kit-prisma-'));

    try {
      writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest));

      for (const [name, text] of Object.entries(kitFiles)) {
        mkdirSync(dirname(join(dir, name)), { recursive: true });
        writeFileSync(join(dir, name), text);
      }

      run(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  test('reads peerDependencies and optionalDependencies and scans .cts and .cjs files', () => {
    for (const [field, file] of [
      ['peerDependencies', 'src/stores.cts'],
      ['optionalDependencies', 'src/stores.cjs'],
    ] as const) {
      prismaKit(
        { [field]: { '@noctcore/auth-prisma': '^1.0.0' } },
        { [file]: 'new PrismaCounterStore(prisma);' },
        (dir) => {
          expect(kitDrift(dir, ROOT)).toEqual([
            "PrismaCounterStore is used but model AuthCounter is not in the kit's schema",
          ]);
        },
      );
    }
  });
});

describe('stores need their models', () => {
  const stores = storeModels(ROOT);

  test('the models of each store are derived from the package source', () => {
    expect(stores.get('PrismaSessionStore')).toEqual(['AuthSession', 'AuthSessionEpoch']);
    expect(stores.get('PrismaCounterStore')).toEqual(['AuthCounter']);
    expect(stores.get('PrismaTokenStore')).toEqual(['AuthToken']);
    expect(stores.get('PrismaMembershipStore')).toEqual(['AuthMember', 'AuthMemberScope']);
    expect(stores.get('PrismaApiKeyStore')).toEqual(['AuthApiKey']);
    expect(stores.get('PrismaInvitationStore')).toEqual(['AuthInvitation']);

    expect(stores.get('PrismaProviderAccountStore')).toEqual([
      'AuthProviderAccount',
      'AuthProviderAccountOwner',
    ]);

    expect(stores.get('PrismaTwoFactorStore')).toEqual([
      'AuthRecoveryCodes',
      'AuthStepUp',
      'AuthTrustedDevice',
      'AuthTwoFactor',
    ]);

    expect(stores.get('deleteExpiredAuthRows')).toEqual(['AuthCounter', 'AuthSession']);
  });

  test('every shipped model belongs to a store', () => {
    const owned = new Set([...stores.values()].flat());

    // AuthOAuthState is a second table for PrismaTokenStore, so no store names it.
    expect([...prismaModels(shipped).keys()].filter((name) => !owned.has(name))).toEqual([
      'AuthOAuthState',
    ]);
  });

  test('the oauth state table has the columns PrismaTokenStore writes', () => {
    const fields = (name: string) =>
      (prismaModels(shipped).get(name) ?? []).filter((line) => !line.startsWith('//'));

    expect(fields('AuthOAuthState')).toEqual(fields('AuthToken'));
    expect(fields('AuthOAuthState')).not.toEqual([]);
  });

  test('fails when a used store lacks a model, including a companion table', () => {
    const source = 'new PrismaSessionStore(prisma); prismaStores({})';

    expect(missingStoreModels(stores, source, new Set(['AuthToken', 'AuthSession']))).toEqual([
      "PrismaSessionStore is used but model AuthSessionEpoch is not in the kit's schema",
    ]);

    expect(missingStoreModels(stores, source, new Set())).toHaveLength(3);
    expect(missingStoreModels(stores, 'nothing', new Set())).toEqual([]);

    expect(
      missingStoreModels(stores, source, new Set(['AuthToken', 'AuthSession', 'AuthSessionEpoch'])),
    ).toEqual([]);
  });

  test('covers deleteExpiredAuthRows and respects its tables option', () => {
    expect(missingStoreModels(stores, 'await deleteExpiredAuthRows(prisma);', new Set())).toEqual([
      "deleteExpiredAuthRows is used but model AuthCounter is not in the kit's schema",
      "deleteExpiredAuthRows is used but model AuthSession is not in the kit's schema",
    ]);

    expect(
      missingStoreModels(
        stores,
        'await deleteExpiredAuthRows(prisma, { batchSize: 100 });',
        new Set(['AuthSession']),
      ),
    ).toEqual(["deleteExpiredAuthRows is used but model AuthCounter is not in the kit's schema"]);

    const sessionsOnly =
      "import { deleteExpiredAuthRows } from '@noctcore/auth-prisma';\n" +
      "await deleteExpiredAuthRows(prisma, { tables: ['sessions'] });";

    expect(missingStoreModels(stores, sessionsOnly, new Set(['AuthSession']))).toEqual([]);

    expect(missingStoreModels(stores, sessionsOnly, new Set())).toEqual([
      "deleteExpiredAuthRows is used but model AuthSession is not in the kit's schema",
    ]);

    const countersOnly =
      'await deleteExpiredAuthRows(prisma, { tables: ["counters"], graceMs: 0 });';

    expect(missingStoreModels(stores, countersOnly, new Set(['AuthCounter']))).toEqual([]);

    expect(missingStoreModels(stores, countersOnly, new Set())).toEqual([
      "deleteExpiredAuthRows is used but model AuthCounter is not in the kit's schema",
    ]);

    const bothCalls =
      "await deleteExpiredAuthRows(prisma, { tables: ['sessions'] });\n" +
      "await deleteExpiredAuthRows(prisma, { tables: ['counters'] });";

    expect(missingStoreModels(stores, bothCalls, new Set())).toEqual([
      "deleteExpiredAuthRows is used but model AuthCounter is not in the kit's schema",
      "deleteExpiredAuthRows is used but model AuthSession is not in the kit's schema",
    ]);

    expect(
      missingStoreModels(
        stores,
        'await deleteExpiredAuthRows(prisma, { tables: selected });',
        new Set(),
      ),
    ).toEqual([
      "deleteExpiredAuthRows is used but model AuthCounter is not in the kit's schema",
      "deleteExpiredAuthRows is used but model AuthSession is not in the kit's schema",
    ]);

    expect(missingStoreModels(stores, 'schedule(deleteExpiredAuthRows);', new Set())).toEqual([
      "deleteExpiredAuthRows is used but model AuthCounter is not in the kit's schema",
      "deleteExpiredAuthRows is used but model AuthSession is not in the kit's schema",
    ]);
  });
});

describe('prisma parsing', () => {
  test('keeps a // inside a string literal', () => {
    expect(stripComment('url String @default("http://x") // note')).toBe(
      'url String @default("http://x") ',
    );
  });

  test('a changed default with // in it is drift', () => {
    const base = 'model AuthA {\n  u String @default("http://a")\n}';

    expect(prismaDrift(base, base.replace('http://a', 'http://b'))).toHaveLength(1);
  });

  test('reads indented models and compares enums', () => {
    const base = 'model AuthA {\n  id String @id\n}\nenum AuthKind {\n  A\n  B\n}';
    const kit = '  model AuthA {\n    id Int @id\n  }\n  enum AuthKind {\n    A\n  }';

    expect(prismaDrift(base, kit)).toHaveLength(2);

    expect(prismaDrift(base, 'enum AuthGone {\n  A\n}')).toEqual([
      'enum AuthGone is not in the shipped schema',
    ]);
  });

  test('a model of the kit named Authors is its own', () => {
    expect(prismaDrift('model AuthA {\n  id String\n}', 'model Authors {\n  id String\n}')).toEqual(
      [],
    );
  });
});
