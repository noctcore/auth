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
