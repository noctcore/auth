import { describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import {
  checkTree,
  guideProblems,
  headerLine,
  kitProblems,
  manifestEntryProblems,
  matrixProblems,
  playwrightVersionProblems,
  readmeProblems,
  rootReadmeProblems,
  stackTable,
  syncReadme,
  tagCopySentence,
  type Kit,
  type KitContext,
  type KitPackage,
} from './check-kits.js';
import { publishedPackages } from './package-tarballs.js';

const packages = publishedPackages().map(({ manifest }) => manifest);
const VERSION = '1.2.3';
const SITE = 'https://noctcore.github.io/auth';

const kit: Kit = {
  name: 'Demo',
  directory: 'demo',
  adapter: '@noctcore/auth',
  stores: ['@noctcore/auth-prisma'],
  docsPage: 'build/node-server',
  firstRelease: '0.15.2',
};

const manifest = {
  name: '@noctcore/example-demo',
  engines: { node: '>=22.12' },
  dependencies: { '@noctcore/auth': '^1.2.3', '@noctcore/auth-prisma': '^1.2.3', pg: '8.0.0' },
  devDependencies: { '@types/node': '22.0.0', vitest: '5.0.0' },
};

const FILES = ['.env.example', 'README.md', 'src/app.ts', 'src/db.ts'];

const PAGES = new Map([
  [
    'learn/csrf',
    '# CSRF\n\n## What goes wrong\n\n### A signed double-submit token\n\n## Caches `in` front\n',
  ],
  ['learn/passwords', '# Passwords\n'],
  ['build/node-server', '# Server\n'],
  ['security/testing', '# Testing\n'],
]);

const context: KitContext = {
  kit,
  manifest,
  version: VERSION,
  files: FILES,
  pageText: (page) => PAGES.get(page),
};

const entry = (n: number, file = 'src/app.ts') =>
  `${n}. \`${file}\`: wires a thing. Stops: an attack ([Learn: CSRF](${SITE}/learn/csrf/)).`;

function readme(
  options: {
    walkthrough?: string[];
    skip?: string;
    stack?: string;
    header?: string;
    extra?: string;
  } = {},
): string {
  const sections: Record<string, string> = {
    Stack: `<!-- kit-stack:start -->\n${options.stack ?? stackTable(manifest)}\n<!-- kit-stack:end -->`,
    'Get it': `\`\`\`sh\nnpx degit noctcore/auth/examples/demo my-app\n\`\`\`\n\n${tagCopySentence(kit.firstRelease)}`,
    'Run it in under 5 minutes': '```sh\ncp .env.example .env\nnpm start\n```',
    'What it shows': `| Feature | File | Docs page |\n| --- | --- | --- |\n| Sign in | \`src/app.ts\` | [A Node server](${SITE}/build/node-server/) |`,
    Walkthrough: (options.walkthrough ?? [1, 2, 3, 4, 5, 6].map((n) => entry(n))).join('\n'),
    'Make it yours': 'Replace the routes.',
    'Tests and updating': 'Run `npm test`.',
  };

  const body = Object.entries(sections)
    .filter(([heading]) => heading !== options.skip)
    .map(([heading, text]) => `## ${heading}\n\n${text}`)
    .join('\n\n');

  return `# Example: Demo\n\nOne line promise.\n\n${options.header ?? headerLine(VERSION)}\n\n${body}\n${options.extra ?? ''}`;
}

const problems = (text: string, overrides: Partial<KitContext> = {}) =>
  readmeProblems(text, { ...context, ...overrides });

describe('readmeProblems', () => {
  test('a README that follows the template has none', () => {
    expect(problems(readme())).toEqual([]);
  });

  test('a missing heading is named', () => {
    for (const heading of ['Stack', 'Get it', 'Walkthrough', 'Tests and updating'])
      expect(problems(readme({ skip: heading })).join('\n')).toContain(
        `missing the "## ${heading}" heading`,
      );
  });

  test('a heading inside a code block is not a heading', () => {
    const text = readme().replace('npm start', '## Walkthrough\nnpm start');

    expect(problems(text)).toEqual([]);
  });

  test('headings out of order and extra "##" headings are reported', () => {
    const swapped = readme()
      .replace('## Make it yours', '## TMP')
      .replace('## Tests and updating', '## Make it yours')
      .replace('## TMP', '## Tests and updating');

    expect(problems(swapped).join('\n')).toContain('out of order');

    expect(problems(readme({ extra: '\n## Bonus\n\ntext' })).join('\n')).toContain(
      '"## Bonus" is not in the template',
    );
  });

  test('a stack table out of sync with package.json is reported', () => {
    const stale = stackTable({
      ...manifest,
      dependencies: { ...manifest.dependencies, pg: '1.0.0' },
    });

    const found = problems(readme({ stack: stale })).join('\n');

    expect(found).toContain('stack table does not match package.json');
    expect(found).toContain('--write');
  });

  test('a tested-against line for another version is reported', () => {
    expect(problems(readme({ header: headerLine('1.0.0') })).join('\n')).toContain(
      'but the current version is 1.2.3',
    );

    expect(problems(readme({ header: 'no header' })).join('\n')).toContain(
      'must be the header line',
    );
  });

  test('the walkthrough needs six to ten entries, each with a file, "Stops:" and a Learn link', () => {
    const five = [1, 2, 3, 4, 5].map((n) => entry(n));
    const eleven = Array.from({ length: 11 }, (_, n) => entry(n + 1));

    expect(problems(readme({ walkthrough: five })).join('\n')).toContain('has 5 entries');
    expect(problems(readme({ walkthrough: eleven })).join('\n')).toContain('has 11 entries');

    const bad = [
      entry(1),
      entry(2, 'src/nope.ts'),
      '3. `src/app.ts`: wires a thing with no attack named.',
      `4. \`src/app.ts\`: wires a thing. Stops: an attack ([Learn: CSRF](${SITE}/build/node-server/)).`,
      entry(5),
      entry(6),
    ];

    const found = problems(readme({ walkthrough: bad })).join('\n');

    expect(found).toContain('entry 2: starts with a file in backticks that is not in the kit');
    expect(found).toContain('entry 3: say the attack it stops');
    expect(found).toContain('entry 3: link the Learn page');
    expect(found).toContain('entry 4: link the Learn page');
  });

  test('a link to a page the site does not have is reported', () => {
    const broken = [entry(1), entry(2), entry(3), entry(4), entry(5)].concat(
      `6. \`src/app.ts\`: wires. Stops: an attack ([Learn](${SITE}/learn/nonsense/)).`,
    );

    expect(problems(readme({ walkthrough: broken })).join('\n')).toContain(
      'learn/nonsense/ is not a page of the site',
    );
  });

  test('the release tag sentence and the degit line must stay', () => {
    const found = problems(readme().replace('from v0.15.2 on', 'from v0.15.1 on')).join('\n');

    expect(found).toContain('A tag copy works from v0.15.2 on.');

    expect(
      problems(readme().replace('from v0.15.2 on', 'from the first release after 0.15.0')).join(
        '\n',
      ),
    ).toContain('A tag copy works from v0.15.2 on.');

    expect(problems(readme().replace('from v0.15.2 on', 'from v0.15.20 on')).join('\n')).toContain(
      'A tag copy works from v0.15.2 on.',
    );

    expect(problems(readme().replace('from v0.15.2 on', 'from\nv0.15.2 on'))).toEqual([]);

    expect(
      problems(readme().replace('from v0.15.2 on', 'from the first release\nafter 0.15.0')).join(
        '\n',
      ),
    ).toContain('A tag copy works from v0.15.2 on.');

    expect(problems(readme().replace('examples/demo', 'examples/other')).join('\n')).toContain(
      'npx degit noctcore/auth/examples/demo my-app',
    );
  });

  test('a "What it shows" row naming a file the kit lacks is reported', () => {
    const found = problems(readme().replace('| `src/app.ts` |', '| `src/gone.ts` |')).join('\n');

    expect(found).toContain('file src/gone.ts is not in the kit');
  });
});

describe('readmeProblems, links and placement', () => {
  const linked = (url: string) => [
    entry(1),
    entry(2),
    entry(3),
    entry(4),
    entry(5),
    `6. \`src/app.ts\`: wires. Stops: an attack ([Learn: CSRF](${url})).`,
  ];

  test('a fragment must name a heading of the page, by the Starlight slug', () => {
    const ok = [
      `${SITE}/learn/csrf/#a-signed-double-submit-token`,
      `${SITE}/learn/csrf/#caches-in-front`,
    ];

    for (const url of ok) expect(problems(readme({ walkthrough: linked(url) }))).toEqual([]);

    const found = problems(readme({ walkthrough: linked(`${SITE}/learn/csrf/#no-such-anchor`) }));

    expect(found.join('\n')).toContain('#no-such-anchor names no heading of that page');
  });

  test('a URL that cannot be parsed is a message, not an exception', () => {
    const found = problems(readme({ walkthrough: linked('https://[broken') }));

    expect(found.join('\n')).toContain('is not a valid URL');
  });

  test('the walkthrough file is the token the entry starts with', () => {
    const late = [entry(1), entry(2), entry(3), entry(4), entry(5)].concat(
      `6. wires \`src/app.ts\`. Stops: an attack ([Learn: CSRF](${SITE}/learn/csrf/)).`,
    );

    expect(problems(readme({ walkthrough: late })).join('\n')).toContain(
      'entry 6: starts with a file',
    );
  });

  test('the header line must be the paragraph right under the promise', () => {
    const moved = readme()
      .replace(`${headerLine(VERSION)}\n\n`, '')
      .replace('## Stack', `Text.\n\n${headerLine(VERSION)}\n\n## Stack`);

    expect(problems(moved).join('\n')).toContain(
      'the line under the promise must be the header line',
    );
  });

  test('without stackVersions a stale table passes, but a missing marker does not', () => {
    const stale = stackTable({
      ...manifest,
      dependencies: { ...manifest.dependencies, pg: '1.0.0' },
    });

    expect(problems(readme({ stack: stale }), { stackVersions: false })).toEqual([]);

    expect(
      problems(readme().replace('<!-- kit-stack:end -->', ''), { stackVersions: false }).join('\n'),
    ).toContain('around the table');
  });
});

describe('readmeProblems, names and every section', () => {
  test('without stackVersions a removed or invented package is still reported', () => {
    const rows = stackTable(manifest).split('\n');
    const removed = rows.filter((row) => !row.startsWith('| pg ')).join('\n');
    const invented = `${stackTable(manifest)}\n| left-pad | 9.9.9 |`;

    const gone = problems(readme({ stack: removed }), { stackVersions: false }).join('\n');
    const extra = problems(readme({ stack: invented }), { stackVersions: false }).join('\n');

    expect(gone).toContain('missing: pg');
    expect(extra).toContain('not in package.json: left-pad');
  });

  test('a broken site link is reported in any section', () => {
    const text = readme().replace(
      'Replace the routes.',
      `See [this](${SITE}/learn/csrf/#no-such-anchor) and [that](${SITE}/learn/gone/).`,
    );

    const found = problems(text).join('\n');

    expect(found).toContain('#no-such-anchor names no heading');
    expect(found).toContain('learn/gone/ is not a page of the site');
  });
});

describe('syncReadme', () => {
  test('regenerates the stack table, header line and tag copy sentence, and is a fixed point', () => {
    const stale = readme({ stack: 'old', header: headerLine('0.0.1') }).replace(
      tagCopySentence(kit.firstRelease),
      'A tag copy works from the first release after 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.',
    );

    const fixed = syncReadme(stale, manifest, VERSION, kit.firstRelease);

    expect(problems(fixed)).toEqual([]);
    expect(syncReadme(fixed, manifest, VERSION, kit.firstRelease)).toBe(fixed);

    const wrongVersion = fixed.replace('v0.15.2', 'v0.15.1');

    expect(syncReadme(wrongVersion, manifest, VERSION, kit.firstRelease)).toBe(fixed);

    const wrapped = fixed.replace(
      tagCopySentence(kit.firstRelease),
      'A tag copy works from the first release\nafter 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.',
    );

    expect(syncReadme(wrapped, manifest, VERSION, kit.firstRelease)).toBe(fixed);
  });
});

describe('kitProblems', () => {
  // The published packages' real version stands in for the kit's range below.
  const real = packages.find((pkg) => pkg.name === '@noctcore/auth')?.version ?? '';

  const onRealManifest = {
    ...manifest,
    dependencies: {
      '@noctcore/auth': `^${real}`,
      '@noctcore/auth-prisma': `^${real}`,
      pg: '8.0.0',
    },
  };

  const onReal = JSON.stringify(onRealManifest);

  function withKit(
    files: Record<string, string>,
    run: (root: string, names: string[]) => void,
  ): void {
    const root = mkdtempSync(join(tmpdir(), 'check-kits-'));

    try {
      const all = {
        'package.json': JSON.stringify(manifest),
        'README.md': readme({ stack: stackTable(onRealManifest) }),
        '.env.example': 'A=1\n',
        'src/app.ts': 'export const a = 1;\n',
        ...files,
      };

      for (const [name, text] of Object.entries(all)) {
        if (text === '') continue;

        mkdirSync(dirname(join(root, name)), { recursive: true });
        writeFileSync(join(root, name), text);
      }

      run(
        root,
        Object.keys(all).filter((name) => all[name as keyof typeof all] !== ''),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }

  const site = { version: VERSION, packages, pageText: (page: string) => PAGES.get(page) };

  test('a conforming kit has none', () => {
    withKit({ 'package.json': onReal }, (root, names) => {
      expect(kitProblems(kit, root, names, site)).toEqual([]);
    });
  });

  test('workspace:* is reported', () => {
    const drifted = JSON.stringify({
      ...manifest,
      dependencies: {
        ...manifest.dependencies,
        '@noctcore/auth': 'workspace:*',
        other: 'workspace:^',
      },
    });

    withKit({ 'package.json': drifted }, (root, names) => {
      const found = kitProblems(kit, root, names, site).join('\n');

      expect(found).toContain('@noctcore/auth is "workspace:*"');
      expect(found).toContain('other is "workspace:^"');
    });
  });

  test('a @noctcore range that is not the current version is reported', () => {
    withKit({}, (root, names) => {
      expect(kitProblems(kit, root, names, site).join('\n')).toContain(`expected "^${real}"`);
    });
  });

  test('a package name other than @noctcore/example-<directory> is reported', () => {
    withKit(
      { 'package.json': JSON.stringify({ ...JSON.parse(onReal), name: 'demo' }) },
      (root, names) => {
        expect(kitProblems(kit, root, names, site).join('\n')).toContain(
          'expected "@noctcore/example-demo"',
        );
      },
    );
  });

  test('a relative import out of the kit is reported', () => {
    withKit(
      {
        'package.json': onReal,
        'src/db.ts': "import { x } from '../../../packages/auth/src/index';\n",
      },
      (root, names) => {
        expect(kitProblems(kit, root, names, site).join('\n')).toContain(
          "points outside the kit's folder",
        );
      },
    );
  });

  test('a bare side-effect import out of the kit is reported', () => {
    withKit(
      { 'package.json': onReal, 'src/db.ts': "import '../../../packages/auth/src/setup';\n" },
      (root, names) => {
        expect(kitProblems(kit, root, names, site).join('\n')).toContain(
          '../../../packages/auth/src/setup',
        );
      },
    );
  });

  test('a missing .env.example is reported', () => {
    withKit({ 'package.json': onReal }, (root, names) => {
      expect(
        kitProblems(
          kit,
          root,
          names.filter((name) => name !== '.env.example'),
          site,
        ).join('\n'),
      ).toContain('.env.example is missing');
    });
  });

  test('a README that drifted from package.json is reported', () => {
    withKit({ 'package.json': onReal, 'README.md': readme({ stack: 'stale' }) }, (root, names) => {
      expect(kitProblems(kit, root, names, site).join('\n')).toContain('stack table');
    });
  });

  test('a kit depending on @noctcore/auth-drizzle must declare a db:check script', () => {
    const drizzleManifest = {
      ...onRealManifest,
      dependencies: {
        '@noctcore/auth': `^${real}`,
        '@noctcore/auth-drizzle': `^${real}`,
      },
    };

    const drizzleReadme = readme({ stack: stackTable(drizzleManifest) });

    withKit(
      { 'package.json': JSON.stringify(drizzleManifest), 'README.md': drizzleReadme },
      (root, names) => {
        expect(kitProblems(kit, root, names, site).join('\n')).toContain(
          'must declare a "db:check" script',
        );
      },
    );

    withKit(
      {
        'package.json': JSON.stringify({
          ...drizzleManifest,
          scripts: { 'db:check': 'auth-drizzle-check-migrations drizzle/' },
        }),
        'README.md': drizzleReadme,
      },
      (root, names) => {
        expect(kitProblems(kit, root, names, site)).toEqual([]);
      },
    );
  });
});

describe('manifestEntryProblems', () => {
  const manifests = new Map([['demo', manifest]]);
  const exists = (page: string) => PAGES.has(page);

  test('a conforming manifest has none', () => {
    expect(manifestEntryProblems([kit], ['demo'], manifests, exists)).toEqual([]);
  });

  test('a folder with no entry, an entry with no folder, and a wrong docs page are reported', () => {
    expect(manifestEntryProblems([kit], ['demo', 'extra'], manifests, exists).join('\n')).toContain(
      'examples/extra is not in examples/kits.json',
    );

    expect(manifestEntryProblems([kit], [], manifests, exists).join('\n')).toContain(
      'there is no folder examples/demo',
    );

    expect(
      manifestEntryProblems([{ ...kit, docsPage: 'build/none' }], ['demo'], manifests, exists).join(
        '\n',
      ),
    ).toContain('docsPage "build/none"');
  });

  test('an adapter or store the kit does not depend on is reported', () => {
    const found = manifestEntryProblems(
      [{ ...kit, adapter: '@noctcore/auth-nestjs', stores: ['@noctcore/auth-redis'] }],
      ['demo'],
      manifests,
      exists,
    ).join('\n');

    expect(found).toContain(
      '@noctcore/auth-nestjs, which examples/demo/package.json does not depend on',
    );

    expect(found).toContain('@noctcore/auth-redis, which');
  });

  test('a missing or malformed firstRelease is reported', () => {
    for (const bad of ['', 'v0.15.2', '0.15']) {
      expect(
        manifestEntryProblems([{ ...kit, firstRelease: bad }], ['demo'], manifests, exists).join(
          '\n',
        ),
      ).toContain('"firstRelease" must be a release version without a leading "v"');
    }
  });
});

describe('playwrightVersionProblems', () => {
  const withPlaywright = (range?: string): KitPackage => ({
    ...manifest,
    devDependencies: range === undefined ? {} : { '@playwright/test': range },
  });

  test('one shared version, or no kit using it, has none', () => {
    expect(
      playwrightVersionProblems(
        new Map([
          ['a', withPlaywright('1.65.2')],
          ['b', withPlaywright('1.65.2')],
          ['c', withPlaywright()],
        ]),
      ),
    ).toEqual([]);

    expect(playwrightVersionProblems(new Map([['a', withPlaywright()]]))).toEqual([]);
  });

  test('two versions are reported with the kits that pin them', () => {
    const found = playwrightVersionProblems(
      new Map([
        ['a', withPlaywright('1.65.2')],
        ['b', withPlaywright('1.66.0')],
      ]),
    ).join('\n');

    expect(found).toContain('1.65.2 (a @playwright/test)');
    expect(found).toContain('1.66.0 (b @playwright/test)');
  });

  test('the playwright package counts too, so a kit cannot pull a second version through it', () => {
    const found = playwrightVersionProblems(
      new Map([
        ['a', withPlaywright('1.65.2')],
        ['b', { ...manifest, dependencies: { playwright: '1.66.0' } }],
      ]),
    ).join('\n');

    expect(found).toContain('1.66.0 (b playwright)');
  });
});

describe('matrixProblems', () => {
  const tree = 'https://github.com/noctcore/auth/tree/main/examples';
  const row = `| Plain node | alone | [A Node server](/auth/build/node-server/) | [demo](${tree}/demo) |`;

  test('a kit in the row of its guide has none', () => {
    expect(matrixProblems(`text\n\n${row}\n`, [kit])).toEqual([]);
  });

  test('a kit missing from the page, in the wrong row, or unknown to kits.json is reported', () => {
    expect(matrixProblems('| nothing here |\n', [kit]).join('\n')).toContain(
      'no row links the Demo kit',
    );

    const wrong = `| Plain node | alone | [Use with NestJS](/auth/build/nestjs/) | [demo](${tree}/demo) |\n`;

    expect(matrixProblems(wrong, [kit]).join('\n')).toContain('not in the row of its guide');

    expect(
      matrixProblems(`${row}\n| x | y | z | [ghost](${tree}/ghost) |\n`, [kit]).join('\n'),
    ).toContain('examples/ghost, which is not in examples/kits.json');

    expect(
      matrixProblems(`${row}\n\nA tag copy works from the first release\nafter 0.15.0.\n`, [
        kit,
      ]).join('\n'),
    ).toContain('first release after 0.15.0');
  });
});

describe('rootReadmeProblems', () => {
  test('catches a retired 0.15.0 tag copy sentence even when wrapped across lines', () => {
    expect(rootReadmeProblems('Each kit README states its first release tag.')).toEqual([]);

    expect(
      rootReadmeProblems(
        'A tag copy works from the first release\nafter 0.15.0: 0.15.0 and earlier tags hold examples.',
      ).join('\n'),
    ).toContain('first release after 0.15.0');
  });
});

describe('guideProblems', () => {
  test('requires the per-kit tag copy sentence when a guide shows a prose tag degit command', () => {
    const withTag =
      'Run `npx degit noctcore/auth/examples/demo#v<version> my-app`. A tag copy works from v0.15.2 on.';

    expect(guideProblems(kit, withTag)).toEqual([]);
    expect(guideProblems(kit, withTag.replace('from v0.15.2 on', 'from\nv0.15.2 on'))).toEqual([]);
    expect(guideProblems(kit, '<StarterKit kit="demo" />')).toEqual([]);

    expect(
      guideProblems(kit, withTag.replace('from v0.15.2 on', 'from the first release after 0.15.0')),
    ).toEqual([
      'site/src/content/docs/build/node-server.mdx: shows a tag copy for examples/demo without "A tag copy works from v0.15.2 on."',
    ]);
  });
});

describe('the repository', () => {
  test('every kit conforms', () => {
    // The stack tables' versions are left to check:kits, since Dependabot moves them.
    expect(checkTree({ stackVersions: false })).toEqual([]);
  });
});
