// What the machine-readable files of the built site must hold, shared by
// llms-checks.test.ts and check-build.ts. Not a test file: bun only runs *.test.ts.
//
// A file that went missing or empty would not fail the Astro build, and a plugin
// can start writing a dash into its generated text without anyone reading it, so
// the build reads them back.

/** The files `starlight-llms-txt` writes at the site root. */
export const LLMS_FILES = ['llms.txt', 'llms-full.txt', 'llms-small.txt'] as const;

const DASHES = /[\u2013\u2014]/u;

export interface GeneratedFile {
  /** A path below dist, such as `llms.txt` or `learn/csrf.md`. */
  readonly name: string;
  /** The text, or `null` when the file is missing. */
  readonly text: string | null;
}

/** A missing or blank file, or one with an em or en dash in it (U+2014, U+2013). */
export function generatedFileProblems(files: readonly GeneratedFile[]): string[] {
  return files.flatMap(({ name, text }) => {
    if (text === null) return [`${name} was not emitted`];
    if (text.trim() === '') return [`${name} is empty`];

    const line = text.split(/\r?\n/u).findIndex((l) => DASHES.test(l));

    return line === -1 ? [] : [`${name}:${line + 1} contains an em or en dash`];
  });
}

/** What `llms.txt` itself must say: it links the two files it indexes, so one plugin's output stands. */
export function llmsIndexProblems(index: string): string[] {
  return ['llms-full.txt', 'llms-small.txt'].flatMap((file) =>
    index.includes(`/${file}`) ? [] : [`llms.txt does not link ${file}`],
  );
}

/**
 * A Markdown copy must keep at least this share of the characters its page shows as text.
 * Measured on the 658 built pages: the lowest is 0.75 (build/several-hostnames), the median
 * 1.34. 0.65 leaves a margin under the lowest, and fails learn/csrf.md cut to 35% (0.52).
 * A page whose copy runs above about 1.86 times its text (174 of the 658 have a ratio of 1.857
 * or more) still passes a 35% cut, so this check catches a gutted copy, not every loss.
 */
export const MIN_BODY_RATIO = 0.65;

/** The characters of text in a built page's content area, without SVG drawings and tags. */
export function contentTextLength(html: string): number {
  const start = html.indexOf('class="sl-markdown-content"');

  if (start === -1) return 0;

  const footer = html.indexOf('<footer', start);
  const end = footer === -1 ? html.indexOf('</main>', start) : footer;

  const content = html
    .slice(html.indexOf('>', start) + 1, end === -1 ? undefined : end)
    .replace(/<svg[\s\S]*?<\/svg>/gu, '')
    .replace(/<a class="sl-anchor-link"[\s\S]*?<\/a>/gu, '');

  return collapse(textOutsideTags(content)).length;
}

/** Walks the markup once and keeps what is outside `<...>`. A count, never output. */
function textOutsideTags(html: string): string {
  let inTag = false;
  let text = '';

  for (const char of html) {
    if (char === '<') inTag = true;
    else if (char === '>' && inTag) inTag = false;
    else if (!inTag) text += char;
  }

  return text;
}

const collapse = (text: string): string => text.replace(/\s+/gu, ' ').trim();

/** What follows the heading and the description line that every copy starts with. */
export function markdownBody(text: string): string {
  return text
    .split(/\r?\n\r?\n/u)
    .slice(1)
    .join('\n\n')
    .replace(/^> .*(?:\r?\n\r?\n)?/u, '');
}

/**
 * A copy whose body is empty, or far shorter than the page's text, lost its content: the
 * heading and the description are always written, so the empty check alone cannot see it.
 */
export function markdownBodyProblems(name: string, text: string, pageTextLength: number): string[] {
  const body = markdownBody(text).trim().length;

  if (body === 0) return [`${name} has a title and no body`];

  return body < pageTextLength * MIN_BODY_RATIO
    ? [`${name} keeps ${body} characters of the page's ${pageTextLength}`]
    : [];
}

/** Code samples the Markdown copies must hold byte for byte: a page's copy, and the file it shows. */
export const VERBATIM_SAMPLES = [
  { copy: 'build/nextjs.md', sample: 'site/snippets/build/nextjs/lib/auth.ts' },
  { copy: 'learn/csrf.md', sample: 'site/snippets/learn/csrf.ts' },
  { copy: 'build/nestjs.md', sample: 'site/snippets/build/nestjs/account.controller.ts' },
  { copy: 'build/nestjs.md', sample: 'site/snippets/build/nestjs/auth.controller.ts' },
] as const;

/**
 * The copy holds the sample file line for line, blank lines included. A sample inside a list
 * item (a Steps block) is indented as a whole by the list, so the indent is read off its first
 * line and applied to the rest.
 */
export function verbatimProblems(
  name: string,
  copy: string,
  samplePath: string,
  sample: string,
): string[] {
  const want = sample.trim().split(/\r?\n/u);
  const lines = copy.split(/\r?\n/u);
  const first = want[0] ?? '';

  const found = lines.some((line, start) => {
    if (!line.endsWith(first) || line.slice(0, line.length - first.length).trim() !== '')
      return false;

    const indent = ' '.repeat(line.length - first.length);

    return want.every((expected, offset) => {
      const got = lines[start + offset];

      return got !== undefined && (expected === '' ? got.trim() === '' : got === indent + expected);
    });
  });

  return found ? [] : [`${name} does not hold ${samplePath} verbatim`];
}
