/**
 * Where the Markdown copy of each built page goes. Shared by the integration that
 * writes the copies (page-markdown.ts) and by scripts/check-build.ts, which
 * checks that each page has one. Plain Node only, so a script can import it.
 */
import { readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);

    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

/** `dist/learn/csrf/index.html` becomes `dist/learn/csrf.md`; the root becomes `index.md`. */
export function markdownPathFor(dist: string, htmlFile: string): string {
  const rel = relative(dist, htmlFile).split(sep).join('/');
  const dir = rel.slice(0, -'index.html'.length).replace(/\/$/, '');

  return join(dist, dir === '' ? 'index.md' : `${dir}.md`);
}

/** Every built page: an `index.html` that is not the 404 page. */
export function builtPages(dist: string): string[] {
  return walk(dist).filter(
    (f) => f.endsWith(`${sep}index.html`) && relative(dist, f) !== '404.html',
  );
}
