import { describe, expect, it } from 'bun:test';
import { generatedFileProblems, llmsIndexProblems } from './llms-checks';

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
