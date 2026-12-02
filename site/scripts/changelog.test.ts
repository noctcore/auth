// Keeps the changelog page tied to what was published: every version of
// packages/auth/CHANGELOG.md from 0.5.0 up (and the version in package.json)
// must be a section with its anchors, the earliest releases must be covered by
// the summarised block, and no anchor may appear twice. The same checks run on
// the built HTML in check-build.ts, and here too when a build is present.
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildChangelog,
  compareVersions,
  formatDate,
  PACKAGES,
  type Entry,
  type ReleasesData,
} from '../src/changelog/model';
import { releaseData } from '../src/changelog/releases';
import { capitalise, renderBlock, renderInline } from '../src/changelog/markdown';
import {
  duplicates,
  idsIn,
  pageProblems,
  publishedVersions,
  requiredVersions,
} from './changelog-checks';

const SITE = join(import.meta.dir, '..');
const REPO = join(SITE, '..');

const entry = (over: Partial<Entry> = {}): Entry => ({
  kind: 'new',
  packages: ['@noctcore/auth'],
  bump: 'minor',
  summary: 'Adds a thing.',
  behaviourChange: null,
  actionNeeded: null,
  docs: null,
  body: '',
  pr: 1,
  issues: [],
  commit: null,
  ...over,
});

const data = (...versions: [string, Entry[]][]): ReleasesData => ({
  versions: versions.map(([version, entries]) => ({ version, date: '2026-01-01', entries })),
  summarised: null,
});

describe('the page holds every published version', () => {
  const view = buildChangelog(releaseData);
  const { ids } = view;

  it('reads a CHANGELOG.md with versions in it', () => {
    expect(publishedVersions().length).toBeGreaterThan(5);
    expect(requiredVersions()).toContain('0.5.0');
  });

  for (const version of requiredVersions()) {
    it(`has a section and an upgrading anchor for ${version}`, () => {
      expect(pageProblems(ids, [version])).toEqual([]);
    });
  }

  it('lists the versions newest first', () => {
    const shown = view.versions.map((v) => v.version);

    expect(shown.slice(0, requiredVersions().length)).toEqual(requiredVersions());
    expect(shown).toEqual([...shown].sort((a, b) => compareVersions(b, a)));
  });

  it('covers 0.2.0 to 0.4.0 in one summarised block', () => {
    const { summarised } = releaseData;

    expect(summarised).not.toBeNull();
    expect(summarised?.from).toBe('0.2.0');
    expect(summarised?.to).toBe('0.4.0');
    expect(summarised?.text.trim()).not.toBe('');

    for (const version of publishedVersions().filter((v) => compareVersions(v, '0.5.0') < 0)) {
      expect(compareVersions(version, summarised?.from ?? '99.0.0')).toBeGreaterThanOrEqual(0);
      expect(compareVersions(version, summarised?.to ?? '0.0.0')).toBeLessThanOrEqual(0);
    }
  });

  it('defines no anchor twice', () => {
    expect(duplicates(ids)).toEqual([]);
  });

  it('fails when a published version is missing', () => {
    const [newest, ...rest] = releaseData.versions;
    const without = { ...releaseData, versions: rest };
    const rebuilt = buildChangelog(without);

    expect(newest).toBeDefined();
    expect(pageProblems(rebuilt.ids)).toContain(`missing #v${newest?.version}`);
    expect(pageProblems(rebuilt.ids)).toContain(`missing #upgrading-to-v${newest?.version}`);
  });

  const built = join(SITE, 'dist', 'changelog', 'index.html');

  it.skipIf(!existsSync(built))('has them all in the built HTML too', () => {
    expect(pageProblems(idsIn(readFileSync(built, 'utf8')))).toEqual([]);
  });
});

describe('the data', () => {
  it('names only the five packages', () => {
    const names = readdirSync(join(REPO, 'packages'))
      .filter((dir) => existsSync(join(REPO, 'packages', dir, 'package.json')))
      .map((dir) => (JSON.parse(readFileSync(join(REPO, 'packages', dir, 'package.json'), 'utf8')) as { name: string }).name)
      .sort();

    expect([...(PACKAGES as readonly string[])].sort()).toEqual(names);
  });

  it('builds without a refused entry', () => {
    expect(() => buildChangelog(releaseData)).not.toThrow();
  });
});

describe('buildChangelog', () => {
  it('groups in display order and lists only behaviour entries for the upgrade', () => {
    const view = buildChangelog(
      data([
        '0.2.0',
        [
          entry({ kind: 'docs', packages: [], summary: 'd' }),
          entry({ kind: 'fix', bump: 'patch', summary: 'f' }),
          entry({ kind: 'behaviour', summary: 'b', behaviourChange: 'It refuses now.' }),
          entry({ kind: 'new', summary: 'n' }),
        ],
      ]),
    );
    const [v] = view.versions;

    expect(v?.groups.map((g) => g.kind)).toEqual(['behaviour', 'new', 'fix', 'docs']);
    expect(v?.upgrade.map((e) => e.summary)).toEqual(['b']);
  });

  it('refuses a duplicate version', () => {
    expect(() => buildChangelog(data(['0.2.0', []], ['0.2.0', []]))).toThrow(/duplicate changelog version/u);
  });

  it('refuses versions that are not newest first', () => {
    expect(() => buildChangelog(data(['0.2.0', []], ['0.3.0', []]))).toThrow(/newest first/u);
  });

  it('refuses a behaviour entry with nothing to read or do', () => {
    expect(() => buildChangelog(data(['0.2.0', [entry({ kind: 'behaviour' })]]))).toThrow(/behaviour entry/u);
  });

  it('refuses a docs link that is not a site path', () => {
    for (const docs of ['https://example.com/', '//example.com/', 'learn/csrf/']) {
      expect(() => buildChangelog(data(['0.2.0', [entry({ docs })]]))).toThrow(/docs must be a path/u);
    }
  });

  it('keeps 0.1.10 and 0.11.0 apart and writes the dots into the ids', () => {
    const view = buildChangelog(data(['0.11.0', []], ['0.1.10', []]));

    expect(view.ids).toEqual(['v0.11.0', 'upgrading-to-v0.11.0', 'v0.1.10', 'upgrading-to-v0.1.10']);
  });
});

describe('Markdown rendering', () => {
  it('escapes raw HTML instead of passing it through', () => {
    const html = renderBlock('hi <img src=x onerror=alert(1)> <script>alert(1)</script>');

    expect(html).not.toContain('<img');
    expect(html).not.toContain('<script');
    expect(html).toContain('&lt;script&gt;');
  });

  it('drops a link target that is not http(s), mailto, a path or a fragment', () => {
    expect(renderInline('[x](javascript:alert(1))')).toBe('<a>x</a>');
    expect(renderInline('[x](//evil.example/)')).toBe('<a>x</a>');
    expect(renderInline('[x](https://example.com/a)')).toBe('<a href="https://example.com/a">x</a>');
    expect(renderInline('[x](/learn/csrf/#why)')).toBe('<a href="/learn/csrf/#why">x</a>');
  });

  it('keeps code, emphasis and lists and unwraps the paragraph of an inline line', () => {
    expect(renderInline('a `b` **c**')).toBe('a <code>b</code> <strong>c</strong>');
    expect(renderBlock('- a\n- b')).toContain('<li>b</li>');
  });

  it('turns headings and images into plain text or nothing', () => {
    const html = renderBlock('# Title\n\n![alt](https://example.com/x.png)');

    expect(html).not.toContain('<h1');
    expect(html).not.toContain('<img');
  });
});

describe('capitalise', () => {
  it('capitalises a labelled paragraph that starts in lower case and leaves code alone', () => {
    expect(capitalise('the hooks now run')).toBe('The hooks now run');
    expect(capitalise('`auth.x` now runs')).toBe('`auth.x` now runs');
  });
});

describe('formatDate', () => {
  it('reads the date as UTC', () => {
    expect(formatDate('2026-12-02')).toBe('2 December 2026');
  });
});
