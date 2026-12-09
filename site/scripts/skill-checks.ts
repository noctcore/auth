// What the agent skill (skills/noctcore-auth/SKILL.md) must hold, shared by
// skill-checks.test.ts (against the files in the repository) and check-build.ts
// (against the built site). Not a test file: bun only runs *.test.ts.
//
// The skill names docs pages and kit files by absolute URL, because it is read
// away from the repository. Every such URL must resolve, so a renamed page or
// kit file fails the build instead of leaving the skill pointing at nothing.

export const RULES_START = '<!-- noctcore-auth-rules:start -->';
export const RULES_END = '<!-- noctcore-auth-rules:end -->';

export const SITE_URL = 'https://noctcore.github.io/auth/';
export const REPO_URL = 'https://github.com/noctcore/auth/';

/** The tasks the routing table must cover, by the words of its first column. */
export const REQUIRED_TASKS = [
  'Add sign-in to Next.js',
  'Add OAuth',
  'Add API keys',
  'Add two-factor',
  'Write a store adapter',
] as const;

const URL_IN_TEXT = /https?:\/\/[^\s)<>"'\]]+/gu;
const DASHES = /[\u2013\u2014]/u;

/** The rules block, markers included, or `null` when a marker is missing. */
export function rulesBlock(text: string): string | null {
  const start = text.indexOf(RULES_START);
  const end = text.indexOf(RULES_END);

  if (start === -1 || end <= start) return null;

  return text.slice(start, end + RULES_END.length);
}

export interface SkillLinks {
  /** Docs paths below the site root, such as `build/nextjs/` or `llms.txt`. */
  readonly pages: readonly string[];
  /** Repository paths, such as `examples/basic/src/routes/oauth.ts`. */
  readonly repoPaths: readonly string[];
  /** Links to anywhere else. */
  readonly other: readonly string[];
}

/** Every URL in the skill, sorted into docs pages, repository paths and the rest. */
export function skillLinks(skill: string): SkillLinks {
  const pages = new Set<string>();
  const repoPaths = new Set<string>();
  const other = new Set<string>();

  for (const [raw] of skill.matchAll(URL_IN_TEXT)) {
    const url = raw.replace(/[.,;:]+$/u, '').split('#')[0] ?? '';

    if (url.startsWith(SITE_URL)) {
      pages.add(url.slice(SITE_URL.length));
    } else if (url.startsWith(REPO_URL)) {
      const path = /^(?:tree|blob)\/main\/(.+)$/u.exec(url.slice(REPO_URL.length))?.[1];

      if (path === undefined) other.add(url);
      else repoPaths.add(path.replace(/\/$/u, ''));
    } else {
      other.add(url);
    }
  }

  return { pages: [...pages], repoPaths: [...repoPaths], other: [...other] };
}

export interface SkillWorld {
  /** True when the built site (or the docs sources) hold this path below the site root. */
  readonly pageExists: (path: string) => boolean;
  /** True when this path exists in the repository. */
  readonly repoPathExists: (path: string) => boolean;
}

/** Problems with the skill file itself: frontmatter, rules block, routing table and links. */
export function skillProblems(skill: string, world: SkillWorld): string[] {
  const problems: string[] = [];
  const frontmatter = /^---\r?\n([\s\S]*?)\r?\n---/u.exec(skill)?.[1] ?? '';

  if (!/^name:\s*noctcore-auth\s*$/mu.test(frontmatter))
    problems.push('SKILL.md: the frontmatter needs "name: noctcore-auth"');

  if (!/^description:\s*\S/mu.test(frontmatter))
    problems.push('SKILL.md: the frontmatter needs a description');

  if (rulesBlock(skill) === null)
    problems.push(`SKILL.md: the rules block must sit between ${RULES_START} and ${RULES_END}`);

  if (DASHES.test(skill)) problems.push('SKILL.md: contains an em or en dash');

  for (const task of REQUIRED_TASKS)
    if (!new RegExp(`^\\|\\s*${task}\\b`, 'mu').test(skill))
      problems.push(`SKILL.md: the routing table has no row for "${task}"`);

  const links = skillLinks(skill);

  // A check that finds nothing to check would pass for ever.
  if (links.pages.length < 5) problems.push('SKILL.md: found fewer than 5 docs links');
  if (links.repoPaths.length < 3) problems.push('SKILL.md: found fewer than 3 kit paths');

  for (const page of links.pages)
    if (!world.pageExists(page)) problems.push(`SKILL.md: ${SITE_URL}${page} does not exist`);

  for (const path of links.repoPaths)
    if (!world.repoPathExists(path))
      problems.push(`SKILL.md: ${REPO_URL}tree/main/${path} does not exist`);

  for (const url of links.other)
    problems.push(`SKILL.md: ${url} is neither a docs page nor a repository path`);

  return problems;
}

/** Problems with the copies of the rules block: each must equal the skill's, character for character. */
export function copyProblems(skill: string, copies: Readonly<Record<string, string>>): string[] {
  const block = rulesBlock(skill);

  if (block === null) return [];

  const problems: string[] = [];
  const names = Object.keys(copies);

  if (names.length === 0) problems.push('no kit README was given to the rules block check');

  for (const [name, text] of Object.entries(copies)) {
    const copy = rulesBlock(text);

    if (copy === null) problems.push(`${name}: the rules block is missing`);
    else if (copy !== block)
      problems.push(`${name}: the rules block differs from skills/noctcore-auth/SKILL.md`);
  }

  return problems;
}
