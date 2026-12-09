import { describe, expect, it } from 'bun:test';
import {
  contentTextLength,
  generatedFileProblems,
  llmsIndexProblems,
  markdownBodyProblems,
  verbatimProblems,
} from './llms-checks';

describe('generatedFileProblems', () => {
  it('accepts a file with text', () => {
    expect(generatedFileProblems([{ name: 'llms.txt', text: '# Docs\n' }])).toEqual([]);
  });

  it('fails on a missing file and on a blank one', () => {
    expect(
      generatedFileProblems([
        { name: 'llms.txt', text: null },
        { name: 'llms-full.txt', text: ' \n' },
      ]),
    ).toEqual(['llms.txt was not emitted', 'llms-full.txt is empty']);
  });

  it('fails on an em dash and on an en dash, naming the line', () => {
    const emDash = `one\ntwo \u2014 three`;
    const enDash = `1\u20132`;

    expect(
      generatedFileProblems([
        { name: 'a.md', text: emDash },
        { name: 'b.md', text: enDash },
      ]),
    ).toEqual(['a.md:2 contains an em or en dash', 'b.md:1 contains an em or en dash']);
  });
});

describe('llmsIndexProblems', () => {
  it('wants links to the full and the small file', () => {
    expect(
      llmsIndexProblems('[a](https://x/auth/llms-full.txt) [b](https://x/auth/llms-small.txt)'),
    ).toEqual([]);
    expect(llmsIndexProblems('[a](https://x/auth/llms-full.txt)')).toEqual([
      'llms.txt does not link llms-small.txt',
    ]);
  });
});

describe('markdownBodyProblems', () => {
  const full = '# Title\n\n> About it.\n\nSome body text that is long enough to count.\n';

  it('accepts a copy that keeps its page', () => {
    expect(markdownBodyProblems('csrf.md', full, 40)).toEqual([]);
  });

  it('fails a copy with only a title, with or without a description', () => {
    expect(markdownBodyProblems('csrf.md', '# Title\n\n> About it.\n\n', 900)).toEqual([
      'csrf.md has a title and no body',
    ]);
    expect(markdownBodyProblems('csrf.md', '# Title\n\n', 900)).toEqual([
      'csrf.md has a title and no body',
    ]);
  });

  it('accepts the lowest real page (0.75) and fails a page cut to 35% (0.52)', () => {
    const copy = (length: number) => `# T\n\n> D\n\n${'x'.repeat(length)}\n`;

    expect(markdownBodyProblems('a.md', copy(750), 1000)).toEqual([]);
    expect(markdownBodyProblems('a.md', copy(520), 1000)).toHaveLength(1);
  });

  it('fails a copy that kept a sliver of its page', () => {
    expect(markdownBodyProblems('csrf.md', full, 4000)[0]).toContain('keeps 44 characters');
  });
});

describe('contentTextLength', () => {
  it('counts text of the content area, not tags or drawings', () => {
    const html =
      '<nav>menu</nav><div class="sl-markdown-content"><p>ab <b>cd</b></p><svg><text>zzzz</text></svg></div><footer>nope</footer></main>after';

    expect(contentTextLength(html)).toBe(5);
  });
});

describe('verbatimProblems', () => {
  it('wants the sample exactly, blank lines included', () => {
    const sample = 'a();\n\nb();\n';

    expect(verbatimProblems('x.md', '```ts\na();\n\nb();\n```', 'x.ts', sample)).toEqual([]);
    expect(
      verbatimProblems('x.md', '1. Step\n\n   ```ts\n   a();\n\n   b();\n   ```', 'x.ts', sample),
    ).toEqual([]);
    expect(verbatimProblems('x.md', '```ts\na();\n\n\nb();\n```', 'x.ts', sample)).toEqual([
      'x.md does not hold x.ts verbatim',
    ]);
  });
});
