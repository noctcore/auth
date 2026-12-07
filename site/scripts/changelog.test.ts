// Keeps the changelog page tied to what was published: every version of
// packages/auth/CHANGELOG.md from 0.5.0 up (and the version in package.json)
// must be a section with its anchors, the earliest releases must be covered by
// the summarised block, and no anchor may appear twice. The same checks run on
// the built HTML in check-build.ts, and here too when a build is present.
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildChangelogView,
  compareVersions,
  isIndependent,
  publishedVersions,
  renderInline as renderInlineShared,
  type FixedReleaseData,
} from '@noctcore/harness/release-notes';
import { capitalise, renderBlock, renderInline } from '../src/changelog/markdown';
import { changelog, releaseData } from '../src/changelog/releases';
import { changelogProblems, config, FIRST_IN_FULL, REPO, requiredIds } from './changelog-checks';

const SITE = join(import.meta.dir, '..');
const FIRST = FIRST_IN_FULL['@noctcore/auth'] ?? '';

function fixedData(): FixedReleaseData {
  if (isIndependent(releaseData)) throw new Error('auth releases every package at one version');

  return releaseData;
}

describe('the page holds every published version', () => {
  const ids = changelog.ids;
  const authVersions = (): string[] => publishedVersions(REPO, config).get('@noctcore/auth') ?? [];

  it('reads the package changelogs', () => {
    expect(authVersions().length).toBeGreaterThan(5);
    expect(requiredIds()).toContain(`v${FIRST}`);
    expect(requiredIds()).toContain(`upgrading-to-v${FIRST}`);
  });

  for (const id of requiredIds()) {
    it(`has #${id}`, () => {
      expect(ids).toContain(id);
    });
  }

  it('lists the versions newest first', () => {
    const shown = fixedData().versions.map((v) => v.version);

    expect(shown).toEqual([...shown].sort((a, b) => compareVersions(b, a)));
  });

  it('covers 0.2.0 to 0.4.0 in one summarised block', () => {
    const { summarised } = releaseData;

    expect(summarised?.from).toBe('0.2.0');
    expect(summarised?.to).toBe('0.4.0');
    expect(summarised?.text.trim()).not.toBe('');

    for (const version of authVersions().filter((v) => compareVersions(v, FIRST) < 0)) {
      expect(compareVersions(version, summarised?.from ?? '99.0.0')).toBeGreaterThanOrEqual(0);
      expect(compareVersions(version, summarised?.to ?? '0.0.0')).toBeLessThanOrEqual(0);
    }
  });

  it('defines no anchor twice', () => {
    expect(changelogProblems(ids.map((id) => ` id="${id}"`).join(''))).toEqual([]);
  });

  it('fails when a published version is missing', () => {
    const data = fixedData();
    const [newest, ...rest] = data.versions;
    const rebuilt = buildChangelogView({ ...data, versions: rest }, config);
    const problems = changelogProblems(rebuilt.ids.map((id) => ` id="${id}"`).join(''));

    expect(newest).toBeDefined();
    expect(problems).toContain(`missing #v${newest?.version}`);
    expect(problems).toContain(`missing #upgrading-to-v${newest?.version}`);
  });

  it('fails when an id appears twice', () => {
    expect(changelogProblems(' id="a" id="a"', [])).toEqual(['duplicate id "a"']);
  });

  const built = join(SITE, 'dist', 'changelog', 'index.html');

  it.skipIf(!existsSync(built))('has them all in the built HTML too', () => {
    expect(changelogProblems(readFileSync(built, 'utf8'))).toEqual([]);
  });
});

describe('the data', () => {
  it('names only the seven packages this repository releases', () => {
    const known = new Set(config.packages);

    expect(config.packages).toHaveLength(7);
    for (const version of fixedData().versions) {
      for (const entry of version.entries) for (const name of entry.packages) expect(known.has(name)).toBe(true);
    }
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

  // The package's zero dependency renderInline is what a site without satteri
  // uses; on every summary of this repository's data it must agree with this one.
  it('agrees with the shared inline renderer on every summary', () => {
    const summaries = fixedData().versions.flatMap((v) => v.entries.map((entry) => entry.summary));

    expect(summaries.length).toBeGreaterThan(80);
    for (const summary of summaries) expect(renderInlineShared(summary)).toBe(renderInline(summary));
  });
});

describe('capitalise', () => {
  it('capitalises a labelled paragraph that starts in lower case and leaves code alone', () => {
    expect(capitalise('the runner now fails')).toBe('The runner now fails');
    expect(capitalise('`harness ci` now runs')).toBe('`harness ci` now runs');
  });
});
