// Kit code in the docs (src/kit-code.ts): the region markers, what a page
// shows of a region, the "View in kit" ref, and the checks over the whole
// tree that the docs build would otherwise fail on later.
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'bun:test';
import {
  extractRegion,
  kitExcerpt,
  KitCodeError,
  parseRegions,
  refFor,
  testedVersion,
  type TagLookup,
} from '../src/kit-code';
import { embedProblems, markerProblems, starterProblems } from './check-kit-code';

const FILE = 'examples/demo/src/app.ts';

/** Whether this OS and user account can create symbolic links (Windows often requires a privilege). */
function canSymlink(): boolean {
  const dir = mkdtempSync(join(tmpdir(), 'kit-code-symlink-probe-'));

  try {
    mkdirSync(join(dir, 'sub'));
    writeFileSync(join(dir, 'target'), '');
    symlinkSync(join(dir, 'target'), join(dir, 'link'));
    symlinkSync(join(dir, 'sub'), join(dir, 'dir-link'), 'dir');

    return true;
  } catch (error) {
    if (process.platform === 'win32') return false;

    throw error;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const CAN_SYMLINK = canSymlink();

describe('region markers', () => {
  it('finds nested regions and drops every marker line from an excerpt', () => {
    const text = [
      'import x from "x";',
      '// #region outer',
      'export function f() {',
      '  // #region inner',
      '  return x;',
      '  // #endregion inner',
      '}',
      '// #endregion outer',
    ].join('\n');

    expect([...parseRegions(text, FILE).keys()]).toEqual(['inner', 'outer']);
    expect(extractRegion(text, FILE, 'outer')).toBe('export function f() {\n  return x;\n}');
    expect(extractRegion(text, FILE, 'inner')).toBe('return x;');
    expect(extractRegion(text, FILE)).toBe(
      'import x from "x";\nexport function f() {\n  return x;\n}',
    );
  });

  it('reads the marker in every comment syntax a kit uses', () => {
    const cases = [
      ['-- #region q', 'select 1;', '-- #endregion q'],
      ['# #region q', 'key: value', '# #endregion q'],
      ['/* #region q */', 'a { b: c; }', '/* #endregion q */'],
      ['<!-- #region q -->', '<p>hi</p>', '<!-- #endregion q -->'],
      ['<!-- #region q --!>', '<p>hi</p>', '<!-- #endregion q --!>'],
      ['// #region q', 'model User {}', '// #endregion q'],
    ];

    for (const lines of cases)
      expect(extractRegion(lines.join('\n'), FILE, 'q')).toBe(lines[1] ?? '');
  });

  it('removes the common indentation and blank edge lines', () => {
    const text = '  // #region r\n\n    a: 1,\n      b: 2,\n\n  // #endregion r';

    expect(extractRegion(text, FILE, 'r')).toBe('a: 1,\n  b: 2,');
  });

  const fails = (text: string, message: RegExp, region?: string) =>
    expect(() => extractRegion(text, FILE, region)).toThrow(message);

  it('fails on an unclosed, unopened, duplicate, overlapping or malformed marker', () => {
    fails('// #region a\nx', /region "a" has no "#endregion a"/u);
    fails('x\n// #endregion a', /closes no open region/u);
    fails('// #region a\n// #endregion a\n// #region a\n// #endregion a', /marked twice/u);
    fails('// #region a\n// #region b\n// #endregion a\n// #endregion b', /do not overlap/u);
    fails('// #region Bad_Name\n// #endregion Bad_Name', /is not a region marker/u);
    fails('// #region\n// #endregion', /is not a region marker/u);
    fails('// #region a\n// #endregion', /is not a region marker/u);
  });

  it('fails on a missing or empty region, naming the ones the file has', () => {
    fails('// #region a\nx\n// #endregion a', /no region "b" \(the file has "a"\)/u, 'b');
    fails('// #region a\n\n// #endregion a', /is empty/u, 'a');
    expect(() => extractRegion('x', FILE, 'a')).toThrow(KitCodeError);
  });

  it('leaves code that only mentions a region alone', () => {
    expect(extractRegion("const s = '#region a';", FILE)).toBe("const s = '#region a';");
  });
});

describe('the View in kit link', () => {
  const kit = { name: 'Demo', directory: 'demo', docsPage: 'build/demo' };

  /** A tag lookup over a fixed list of paths the tag v1.2.0 has. */
  const tagWith = (...paths: string[]): TagLookup => ({
    hasTag: (tag) => tag === 'v1.2.0',
    has: (tag, path) => tag === 'v1.2.0' && paths.includes(path),
  });

  it('names the release tag when the tag has the file', () => {
    const tags = tagWith('examples/demo', 'examples/demo/src/app.ts');

    expect(refFor(kit, 'examples/demo/src/app.ts', '1.2.0', tags)).toEqual({
      ref: 'v1.2.0',
      released: true,
    });
  });

  it('names main for a file newer than the release, a kit no release has, and a missing tag', () => {
    expect(refFor(kit, 'examples/demo/src/new.ts', '1.2.0', tagWith('examples/demo'))).toEqual({
      ref: 'main',
      released: false,
      reason: 'newer',
    });
    expect(refFor(kit, 'examples/demo/src/app.ts', '1.2.0', tagWith())).toEqual({
      ref: 'main',
      released: false,
      reason: 'unreleased',
    });
    expect(refFor(kit, 'examples/demo', '9.9.9', tagWith('examples/demo'))).toEqual({
      ref: 'main',
      released: false,
      reason: 'no-tag',
    });
  });

  it('points a real excerpt at its file, titled by its path inside the kit', () => {
    const everyTag: TagLookup = { hasTag: () => true, has: () => true };
    const excerpt = kitExcerpt({ kit: 'basic', file: 'package.json' }, undefined, everyTag);

    expect(excerpt.title).toBe('package.json');
    expect(excerpt.path).toBe('examples/basic/package.json');
    expect(excerpt.url).toBe(
      `https://github.com/noctcore/auth/blob/v${testedVersion()}/examples/basic/package.json`,
    );
  });

  it.skipIf(!CAN_SYMLINK)('refuses a symbolic link that leaves the kit folder', () => {
    const root = mkdtempSync(join(tmpdir(), 'kit-code-'));

    try {
      mkdirSync(join(root, 'examples', 'demo'), { recursive: true });
      mkdirSync(join(root, 'packages', 'auth'), { recursive: true });
      writeFileSync(
        join(root, 'examples', 'kits.json'),
        JSON.stringify({ kits: [{ name: 'Demo', directory: 'demo', docsPage: 'build/demo' }] }),
      );
      writeFileSync(join(root, 'packages', 'auth', 'package.json'), '{"version":"1.2.0"}');
      writeFileSync(join(root, 'secret.ts'), 'export const secret = 1;');
      writeFileSync(join(root, 'examples', 'demo', 'inside.ts'), 'export const inside = 1;');

      symlinkSync(join(root, 'secret.ts'), join(root, 'examples', 'demo', 'outside.ts'));
      symlinkSync(
        join(root, 'examples', 'demo', 'inside.ts'),
        join(root, 'examples', 'demo', 'alias.ts'),
      );

      const tags = tagWith();

      expect(() => kitExcerpt({ kit: 'demo', file: 'outside.ts' }, root, tags)).toThrow(
        /resolves outside examples\/demo/u,
      );
      expect(kitExcerpt({ kit: 'demo', file: 'alias.ts' }, root, tags).code).toBe(
        'export const inside = 1;',
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it.skipIf(!CAN_SYMLINK)('refuses a kit folder that is a symbolic link out of examples', () => {
    const root = mkdtempSync(join(tmpdir(), 'kit-code-'));

    try {
      mkdirSync(join(root, 'examples'), { recursive: true });
      mkdirSync(join(root, 'outside'), { recursive: true });
      mkdirSync(join(root, 'packages', 'auth'), { recursive: true });
      writeFileSync(
        join(root, 'examples', 'kits.json'),
        JSON.stringify({ kits: [{ name: 'Escape', directory: 'esc', docsPage: 'build/esc' }] }),
      );
      writeFileSync(join(root, 'packages', 'auth', 'package.json'), '{"version":"1.2.0"}');
      writeFileSync(join(root, 'outside', 'secret.ts'), 'export const secret = 1;');

      symlinkSync(join(root, 'outside'), join(root, 'examples', 'esc'), 'dir');

      expect(() => kitExcerpt({ kit: 'esc', file: 'secret.ts' }, root, tagWith())).toThrow(
        /examples\/esc resolves outside examples/u,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('refuses an unknown kit, a missing file and a path out of the kit', () => {
    expect(() => kitExcerpt({ kit: 'nope', file: 'a.ts' })).toThrow(/not in examples\/kits\.json/u);
    expect(() => kitExcerpt({ kit: 'basic', file: 'src/none.ts' })).toThrow(/does not exist/u);
    expect(() => kitExcerpt({ kit: 'basic', file: '../kits.json' })).toThrow(/inside examples/u);
  });
});

describe('the Starter kit callouts', () => {
  /** A repository with two kits on one guide, and that guide's text. */
  function withGuide(text: string, run: (root: string) => void) {
    const root = mkdtempSync(join(tmpdir(), 'kit-starter-'));

    try {
      mkdirSync(join(root, 'examples'), { recursive: true });
      mkdirSync(join(root, 'site', 'src', 'content', 'docs', 'build'), { recursive: true });
      writeFileSync(
        join(root, 'examples', 'kits.json'),
        JSON.stringify({
          kits: [
            { name: 'One', directory: 'one', docsPage: 'build/demo' },
            { name: 'Two', directory: 'two', docsPage: 'build/demo' },
          ],
        }),
      );
      writeFileSync(join(root, 'site', 'src', 'content', 'docs', 'build', 'demo.mdx'), text);
      writeFileSync(
        join(root, 'site', 'src', 'content', 'docs', 'build', 'other.mdx'),
        '# Other\n',
      );
      run(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }

  const ending = (...kits: string[]) =>
    `# Demo\n\n## Starter kit\n\n${kits.map((kit) => `<StarterKit kit="${kit}" />`).join('\n\n')}\n`;

  it('accepts one callout for every kit that shares the guide, in any order', () => {
    withGuide(ending('two', 'one'), (root) => expect(starterProblems(root)).toEqual([]));
  });

  it("reports a kit without its callout, another guide's kit and a repeat", () => {
    withGuide(ending('one'), (root) =>
      expect(starterProblems(root).join('\n')).toContain('missing: two'),
    );
    withGuide(ending('one', 'two', 'three'), (root) =>
      expect(starterProblems(root).join('\n')).toContain("not this guide's kit: three"),
    );
    withGuide(ending('one', 'two', 'two'), (root) =>
      expect(starterProblems(root).join('\n')).toContain('twice: two'),
    );
    withGuide('# Demo\n', (root) =>
      expect(starterProblems(root).join('\n')).toContain('end the guide with "## Starter kit"'),
    );
  });
});

describe('the tree', () => {
  it('every region marker in every kit file is well formed', () => {
    expect(markerProblems()).toEqual([]);
  });

  it('every <KitCode> on a docs page names a kit, file and region that exist', () => {
    expect(embedProblems()).toEqual([]);
  });

  it("every kit's guide ends with its Starter kit callout, and no other page has one", () => {
    expect(starterProblems()).toEqual([]);
  });
});
