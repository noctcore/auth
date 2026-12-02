/**
 * The changeset entry format: parsing (strict for new changesets, tolerant for
 * history), grouping and rendering, with a golden render of 0.12.0 from the
 * changesets that release was made from.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  buildEntry,
  classify,
  compareVersions,
  firstSentence,
  parseEntryBody,
  renderPackageLine,
  renderReleaseNotes,
  renderRootChangelog,
  splitParagraphs,
  upsertVersion,
  type Entry,
  type VersionRecord,
} from './notes.js';
import { parseChangesetFile } from './changeset-file.js';
import { buildVersionRecord, type PendingChangeset } from './repo.js';
import type { FullOrigin } from './origins.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));

const PACKAGES = [
  '@noctcore/auth',
  '@noctcore/auth-nestjs',
  '@noctcore/auth-prisma',
  '@noctcore/auth-redis',
  '@noctcore/auth-trpc',
];

function entry(overrides: Partial<Entry>): Entry {
  return {
    kind: 'fix',
    packages: ['@noctcore/auth'],
    bump: 'patch',
    summary: 'Fix a thing.',
    behaviourChange: null,
    actionNeeded: null,
    docs: null,
    body: '',
    pr: null,
    issues: [],
    commit: null,
    ...overrides,
  };
}

void describe('splitParagraphs', () => {
  void test('splits on blank lines and keeps a fenced block with blank lines whole', () => {
    const text = 'One\nstill one\n\nTwo\n\n```ts\nconst a = 1;\n\nconst b = 2;\n```\n\n\nThree';

    assert.deepEqual(splitParagraphs(text), [
      'One\nstill one',
      'Two',
      '```ts\nconst a = 1;\n\nconst b = 2;\n```',
      'Three',
    ]);
  });
});

void describe('firstSentence', () => {
  void test('stops at the first sentence end outside code spans', () => {
    assert.equal(
      firstSentence('Add `csrfGate(app)` for `main.ts`. Nest runs middleware late.'),
      'Add `csrfGate(app)` for `main.ts`.',
    );
  });

  void test('skips abbreviations and stops inside code spans', () => {
    assert.equal(
      firstSentence('Use a store, e.g. Redis, with `a. B` inside. Then more.'),
      'Use a store, e.g. Redis, with `a. B` inside.',
    );
  });

  void test('returns the whole text when it is one sentence', () => {
    assert.equal(firstSentence('One sentence\nover two lines.'), 'One sentence over two lines.');
  });
});

void describe('parseEntryBody, strict', () => {
  const body = [
    'Add `auth.revokeAll()` to end every session of a user.',
    'Behaviour change: sign-out now ends sessions on every device.',
    'Action needed: call `auth.flush()` on shutdown.',
    'Docs: /learn/revocation-races/',
    'The full story, with details.',
    'And a second paragraph.',
  ].join('\n\n');

  void test('reads every labeled paragraph and keeps the rest as the body', () => {
    const { fields, problems } = parseEntryBody(body, { strict: true });

    assert.deepEqual(problems, []);

    assert.deepEqual(fields, {
      summary: 'Add `auth.revokeAll()` to end every session of a user.',
      behaviourChange: 'sign-out now ends sessions on every device.',
      actionNeeded: 'call `auth.flush()` on shutdown.',
      docs: '/learn/revocation-races/',
      body: 'The full story, with details.\n\nAnd a second paragraph.',
    });
  });

  void test('refuses a first paragraph that is not a one-line summary', () => {
    const long = `${'A long summary. '.repeat(20)}`;

    assert.match(parseEntryBody(long, { strict: true }).problems.join('\n'), /one-line summary/u);

    assert.match(
      parseEntryBody('First line\nsecond line', { strict: true }).problems.join('\n'),
      /one-line summary/u,
    );
  });

  void test('refuses unknown, bold and misspelled labels', () => {
    const problems = parseEntryBody(
      'Summary.\n\nNote: something.\n\n**Behaviour change:** bold.\n\nBehavior change: spelled the other way.',
      { strict: true },
    ).problems;

    assert.equal(problems.length, 3);
    assert.match(problems[0] ?? '', /unknown label "Note:"/u);
    assert.match(problems[1] ?? '', /as "Behaviour change: "/u);
    assert.match(problems[2] ?? '', /as "Behaviour change: "/u);
  });

  void test('refuses a Docs value that is not a site path, and duplicate labels', () => {
    const problems = parseEntryBody(
      'Summary.\n\nDocs: see the guide\n\nAction needed: one.\n\nAction needed: two.',
      { strict: true },
    ).problems;

    assert.equal(problems.length, 2);
    assert.match(problems[0] ?? '', /one site path/u);
    assert.match(problems[1] ?? '', /appears twice/u);
  });

  void test('accepts a Docs link to the live site and stores only its path', () => {
    const { fields, problems } = parseEntryBody(
      'Summary.\n\nDocs: https://noctcore.github.io/auth/reference/configuration/#session',
      { strict: true },
    );

    assert.deepEqual(problems, []);
    assert.equal(fields.docs, '/reference/configuration/#session');
  });
});

void describe('parseEntryBody, history', () => {
  void test('takes the first sentence of a long first paragraph and keeps the whole paragraph', () => {
    const first = `First sentence here. ${'Then a long explanation. '.repeat(10).trim()}`;
    const { fields } = parseEntryBody(`${first}\n\nMore.`);

    assert.equal(fields.summary, 'First sentence here.');
    assert.equal(fields.body, `${first}\n\nMore.`);
  });

  void test('takes a short one-line first paragraph whole, as a new changeset writes it', () => {
    const { fields } = parseEntryBody('One line. Two sentences.\n\nMore.');

    assert.equal(fields.summary, 'One line. Two sentences.');
    assert.equal(fields.body, 'More.');
  });

  void test('reads the bold and legacy label spellings older changesets used', () => {
    const { fields } = parseEntryBody(
      [
        'Summary.',
        '**Behaviour change:** one.',
        '**Behaviour change.** two.',
        'Upgrade note: migrate rows.',
        'Docs: `adoptLegacySessions` is prose, not a path.',
        '**New: a heading in bold** stays in the body.',
      ].join('\n\n'),
    );

    assert.equal(fields.behaviourChange, 'one.\n\ntwo.');
    assert.equal(fields.actionNeeded, 'migrate rows.');
    assert.equal(fields.docs, null);

    assert.equal(
      fields.body,
      'Docs: `adoptLegacySessions` is prose, not a path.\n\n**New: a heading in bold** stays in the body.',
    );
  });
});

void describe('parseChangesetFile', () => {
  void test('reads quoted and bare package names and the body', () => {
    const file = '---\n\'@noctcore/auth\': minor\n"@noctcore/auth-trpc": patch\n---\n\nText.\n';

    assert.deepEqual(parseChangesetFile(file), {
      releases: [
        { name: '@noctcore/auth', type: 'minor' },
        { name: '@noctcore/auth-trpc', type: 'patch' },
      ],
      body: 'Text.',
    });
  });

  void test('reads an empty changeset', () => {
    assert.deepEqual(parseChangesetFile('---\n---\n'), { releases: [], body: '' });
  });

  void test('throws on a file without front matter or with a broken line', () => {
    assert.throws(() => parseChangesetFile('Just text.'), /frontmatter/u);
    assert.throws(() => parseChangesetFile("---\n'@noctcore/auth': huge\n---\n"), /version type/u);
  });
});

void describe('classify and buildEntry', () => {
  const plain = { behaviourChange: null, actionNeeded: null };

  void test('groups by the owner rules', () => {
    assert.equal(classify({ packages: ['a'], bump: 'minor', ...plain }), 'new');
    assert.equal(classify({ packages: ['a'], bump: 'patch', ...plain }), 'fix');
    assert.equal(classify({ packages: [], bump: null, ...plain }), 'docs');
    assert.equal(classify({ packages: ['a'], bump: 'major', ...plain }), 'behaviour');

    assert.equal(
      classify({ packages: ['a'], bump: 'patch', behaviourChange: null, actionNeeded: 'x' }),
      'behaviour',
    );

    assert.equal(
      classify({ packages: ['a'], bump: 'minor', behaviourChange: 'x', actionNeeded: null }),
      'behaviour',
    );
  });

  void test('drops an empty changeset with no text and files one with text under Docs', () => {
    assert.equal(buildEntry({ releases: [], body: '' }), null);
    assert.equal(buildEntry({ releases: [], body: 'A guide moved.' })?.kind, 'docs');
  });

  void test('takes the highest bump and sorts the packages', () => {
    const built = buildEntry(
      {
        releases: [
          { name: '@noctcore/auth-trpc', type: 'patch' },
          { name: '@noctcore/auth', type: 'minor' },
        ],
        body: 'Summary.',
      },
      { pr: 9, issues: [3], commit: 'abc' },
    );

    assert.deepEqual(built?.packages, ['@noctcore/auth', '@noctcore/auth-trpc']);
    assert.equal(built?.bump, 'minor');
    assert.equal(built?.pr, 9);
  });
});

void describe('versions', () => {
  void test('orders versions by semver, prereleases before their release', () => {
    const sorted = ['0.10.0', '1.0.0', '0.9.0', '1.0.0-rc.10', '1.0.0-rc.2'].sort(compareVersions);

    assert.deepEqual(sorted, ['0.9.0', '0.10.0', '1.0.0-rc.2', '1.0.0-rc.10', '1.0.0']);
  });

  void test('upsertVersion replaces a version in place and keeps newest first', () => {
    const record = (version: string, date: string): VersionRecord => ({
      version,
      date,
      entries: [],
    });

    const data = { versions: [record('0.12.0', 'a'), record('0.9.0', 'b')], summarised: null };
    const next = upsertVersion(upsertVersion(data, record('0.10.0', 'c')), record('0.12.0', 'd'));

    assert.deepEqual(
      next.versions.map((v) => `${v.version} ${v.date}`),
      ['0.12.0 d', '0.10.0 c', '0.9.0 b'],
    );
  });
});

void describe('rendering', () => {
  void test('puts the pre-1.0 warning on 0.x only', () => {
    const notes = (version: string): string =>
      renderReleaseNotes({ version, date: 'x', entries: [] }, { packages: PACKAGES });

    assert.match(notes('0.13.0'), /^> \[!WARNING\]/u);
    assert.doesNotMatch(notes('1.0.0'), /WARNING/u);
  });

  void test('renders sections in order and an entry with its links, labels and details', () => {
    const notes = renderReleaseNotes(
      {
        version: '0.13.0',
        date: 'x',
        entries: [
          entry({ kind: 'docs', packages: [], summary: 'Docs moved.' }),
          entry({ kind: 'fix', summary: 'Fixed.', pr: 12 }),
          entry({
            kind: 'behaviour',
            summary: 'Stricter.',
            behaviourChange: 'old cookies are refused.',
            actionNeeded: 'rotate.',
            docs: '/learn/x/',
            body: 'Long text.',
            pr: 11,
          }),
        ],
      },
      { packages: PACKAGES },
    );

    const order = ['### Behaviour changes', '### Fixes', '### Docs'].map((h) => notes.indexOf(h));

    assert.deepEqual(
      [...order].sort((a, b) => a - b),
      order,
    );

    assert.ok(order.every((index) => index > 0));

    assert.ok(
      notes.includes(
        '- `@noctcore/auth`: Stricter. ([#11](https://github.com/noctcore/auth/pull/11), [docs](https://noctcore.github.io/auth/learn/x/))\n\n  **Behaviour change:** old cookies are refused.\n\n  **Action needed:** rotate.\n\n  <details><summary>Details</summary>\n\n  Long text.\n\n  </details>',
      ),
    );

    assert.ok(notes.includes('\n- Docs moved.\n'));
    assert.doesNotMatch(notes, /Thanks|Updated dependencies|commit\//u);
  });

  void test('renders a package line with no hash, author or dependency noise', () => {
    const line = renderPackageLine(
      { summary: 'Added.', behaviourChange: 'b.', actionNeeded: null, docs: null, body: 'x' },
      { pr: 5 },
    );

    assert.equal(
      line,
      '\n\n- Added. ([#5](https://github.com/noctcore/auth/pull/5))\n\n  **Behaviour change:** b.\n',
    );
  });

  void test('renders the root changelog newest first with the summarised block last', () => {
    const text = renderRootChangelog({
      versions: [
        { version: '0.6.0', date: '2026-11-19', entries: [entry({})] },
        { version: '0.5.0', date: '2026-11-17', entries: [] },
      ],
      summarised: { from: '0.2.0', to: '0.4.0', text: 'Early days.' },
    });

    assert.ok(text.indexOf('## 0.6.0 (2026-11-19)') < text.indexOf('## 0.5.0 (2026-11-17)'));
    assert.ok(text.trimEnd().endsWith('## 0.2.0 to 0.4.0\n\nEarly days.'));
    assert.match(text, /\[!WARNING\]/u);
  });
});

void describe('0.12.0 golden render', () => {
  void test('the combined release body from the 0.12.0 changesets', () => {
    const dir = join(FIXTURES, '0.12.0');

    const origins = JSON.parse(readFileSync(join(dir, 'origins.json'), 'utf8')) as Record<
      string,
      FullOrigin
    >;

    const changesets: PendingChangeset[] = readdirSync(dir)
      .filter((file) => file.endsWith('.md'))
      .sort()
      .map((file) => ({
        id: file.slice(0, -3),
        ...parseChangesetFile(readFileSync(join(dir, file), 'utf8')),
      }));

    const record = buildVersionRecord(changesets, origins, '0.12.0', '2026-12-02');
    const expected = readFileSync(join(FIXTURES, '0.12.0.release.md'), 'utf8');

    assert.equal(renderReleaseNotes(record, { packages: PACKAGES }), expected);

    assert.deepEqual(
      record.entries.map((e) => [e.kind, e.pr]),
      [
        ['behaviour', 247],
        ['behaviour', 249],
        ['new', 248],
        ['new', 251],
      ],
    );
  });
});
