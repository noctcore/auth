/**
 * Post-build check of dist/. A wrong `base` builds green and 404s every asset,
 * so this reads the emitted HTML: the overview exists, every root-relative
 * href/src sits under /auth/ and resolves to an emitted file, and every
 * `#fragment` names an id on its target page. The checks are in link-check.ts.
 * It also reads back the machine-readable files (llms.txt, llms-full.txt,
 * llms-small.txt and a Markdown copy of every page: llms-checks.ts) and the agent
 * skill's links (skill-checks.ts).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { builtPages, markdownPathFor } from '../src/integrations/page-markdown-paths';
import { changelogProblems } from './changelog-checks';
import { checkSite, type Page } from './link-check';
import {
  generatedFileProblems,
  LLMS_FILES,
  llmsIndexProblems,
  contentTextLength,
  markdownBodyProblems,
  VERBATIM_SAMPLES,
  verbatimProblems,
  type GeneratedFile,
} from './llms-checks';
import { copyProblems, skillProblems } from './skill-checks';

const BASE = '/auth';
const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST = join(SITE, 'dist');
const HOOKS_SOURCE = join(SITE, '..', 'packages/auth/src/core/hooks.ts');
const HOOKS_PAGE = join(SITE, 'src/content/docs/reference/hooks.mdx');
const REPO = resolve(SITE, '..');

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);

    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

function emitted(pathname: string): boolean {
  const rel = decodeURIComponent(pathname.slice(BASE.length + 1));

  const candidates =
    rel === '' || rel.endsWith('/')
      ? [join(DIST, rel, 'index.html')]
      : [join(DIST, rel), join(DIST, rel, 'index.html')];

  return candidates.some((c) => existsSync(c));
}

/** `dist/learn/csrf/index.html` is served as `/auth/learn/csrf/`. */
function pagePath(file: string): string {
  const rel = relative(DIST, file).split(sep).join('/');
  const dir = rel.endsWith('index.html') ? rel.slice(0, -'index.html'.length) : rel;

  return `${BASE}/${dir}`;
}

/**
 * The hook names the code defines (the members of `AuthHooks`), which must be
 * the ones `mergeHooks` merges (`HOOK_NAMES`), and the names that have a row
 * (`| \`name\` |`) on the hooks reference page, above its closing section.
 * Reads the sources, so a hook added to the code without a row fails the build.
 */
function hookProblems(source: string, page: string): string[] {
  const body = /export interface AuthHooks<[^\n]*\{\n([\s\S]*?)\n\}\n/u.exec(source)?.[1] ?? '';
  const listed = /const HOOK_NAMES: [^=]*= \[([\s\S]*?)\];/u.exec(source)?.[1] ?? '';
  const defined = [...body.matchAll(/^ {2}(\w+): /gmu)].map((m) => m[1] ?? '');
  const merged = [...listed.matchAll(/'(\w+)'/gu)].map((m) => m[1] ?? '');
  const table = page.split('\n## Where the table comes from')[0] ?? '';
  const rows = [...table.matchAll(/^\| `(\w+)` \|/gmu)].map((m) => m[1] ?? '');
  const problems: string[] = [];

  // A parse that finds nothing must fail, not pass with nothing to compare.
  if (defined.length === 0) problems.push('no hook found in the AuthHooks interface of core/hooks.ts');
  if (merged.length === 0) problems.push('no name found in HOOK_NAMES of core/hooks.ts');
  if (!page.includes('\n## Where the table comes from')) problems.push('reference/hooks.mdx lost its closing section');

  for (const name of defined)
    if (!merged.includes(name)) problems.push(`hook ${name} is not in HOOK_NAMES, so mergeHooks drops it`);
  for (const name of merged)
    if (!defined.includes(name)) problems.push(`HOOK_NAMES lists ${name}, which AuthHooks does not define`);
  for (const name of defined)
    if (!rows.includes(name)) problems.push(`hook ${name} has no row on reference/hooks.mdx`);
  for (const name of rows)
    if (!defined.includes(name)) problems.push(`reference/hooks.mdx has a row for ${name}, which is not a hook`);
  for (const name of new Set(rows))
    if (rows.filter((row) => row === name).length > 1) problems.push(`reference/hooks.mdx has ${name} twice`);

  return problems;
}

if (!existsSync(join(DIST, 'index.html'))) {
  console.error('check-build: dist/index.html was not emitted');
  process.exit(1);
}

const pages: Page[] = walk(DIST)
  .filter((f) => f.endsWith('.html'))
  .map((file) => ({ path: pagePath(file), html: readFileSync(file, 'utf8') }));

const { failures, checked } = checkSite(pages, { base: BASE, exists: emitted });

// The changelog page holds a section and an upgrading anchor for every published
// version, and defines no id twice (changelog-checks.ts).
const changelog = pages.find((p) => p.path === `${BASE}/changelog/`);

if (!changelog) {
  failures.push('the changelog page was not emitted');
} else {
  failures.push(...changelogProblems(changelog.html).map((p) => `${changelog.path}: ${p}`));
}

failures.push(
  ...hookProblems(readFileSync(HOOKS_SOURCE, 'utf8'), readFileSync(HOOKS_PAGE, 'utf8')),
);

// The llms files and a Markdown copy of every page exist, hold text and carry no em or en dash.
const readOptional = (file: string): string | null =>
  existsSync(file) ? readFileSync(file, 'utf8') : null;

const markdownFiles: GeneratedFile[] = builtPages(DIST).map((html) => {
  const file = markdownPathFor(DIST, html);

  return { name: relative(DIST, file).split(sep).join('/'), text: readOptional(file) };
});

const llmsFiles: GeneratedFile[] = LLMS_FILES.map((name) => ({
  name,
  text: readOptional(join(DIST, name)),
}));

failures.push(...generatedFileProblems([...llmsFiles, ...markdownFiles]));

// A copy keeps the body of its page (the heading and description are always written, so an
// empty copy would pass the check above), and the code samples come through byte for byte.
for (const html of builtPages(DIST)) {
  const file = markdownPathFor(DIST, html);
  const text = readOptional(file);

  if (text !== null)
    failures.push(
      ...markdownBodyProblems(
        relative(DIST, file).split(sep).join('/'),
        text,
        contentTextLength(readFileSync(html, 'utf8')),
      ),
    );
}

for (const { copy, sample } of VERBATIM_SAMPLES) {
  const text = readOptional(join(DIST, copy));
  const source = readOptional(join(REPO, sample));

  if (text === null || source === null) failures.push(`${copy} or ${sample} is missing`);
  else failures.push(...verbatimProblems(copy, text, sample, source));
}

const llmsIndex = llmsFiles.find((f) => f.name === 'llms.txt')?.text;

if (llmsIndex) failures.push(...llmsIndexProblems(llmsIndex));

// The skill's docs links resolve in dist, its kit paths on disk, and the rules block in every
// kit README is the skill's own.
const skill = readOptional(join(REPO, 'skills', 'noctcore-auth', 'SKILL.md'));

if (skill === null) {
  failures.push('skills/noctcore-auth/SKILL.md is missing');
} else {
  failures.push(
    ...skillProblems(skill, {
      pageExists: (path) => emitted(`${BASE}/${path}`),
      repoPathExists: (path) => existsSync(join(REPO, path)),
    }),
  );

  const kits = (
    JSON.parse(readFileSync(join(REPO, 'examples', 'kits.json'), 'utf8')) as {
      kits: { directory: string }[];
    }
  ).kits;

  failures.push(
    ...copyProblems(
      skill,
      Object.fromEntries(
        kits.map(({ directory }) => {
          const file = `examples/${directory}/README.md`;

          return [file, readOptional(join(REPO, file)) ?? ''];
        }),
      ),
    ),
  );
}

console.log(
  `check-build: ${pages.length} HTML pages, ${checked} references checked, ${LLMS_FILES.length} llms files and ${markdownFiles.length} Markdown copies read`,
);

if (failures.length > 0) {
  const unique = [...new Set(failures)];

  console.error(`check-build: ${unique.length} failure(s)\n  ${unique.slice(0, 50).join('\n  ')}`);
  process.exit(1);
}
