import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LLMS_FILES } from './llms-checks';
import {
  copyProblems,
  rulesBlock,
  skillLinks,
  skillProblems,
  SITE_URL,
  type SkillWorld,
} from './skill-checks';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const DOCS = join(REPO, 'site', 'src', 'content', 'docs');
const read = (path: string) => readFileSync(join(REPO, path), 'utf8');

const skill = read('skills/noctcore-auth/SKILL.md');
const kits = (JSON.parse(read('examples/kits.json')) as { kits: { directory: string }[] }).kits;

/** The docs sources stand in for the built site; check-build.ts runs the same check against dist. */
const world: SkillWorld = {
  pageExists: (path) => {
    if ((LLMS_FILES as readonly string[]).includes(path)) return true;

    const slug = path.replace(/\/$/u, '');

    return ['.mdx', '.md', '/index.mdx', '/index.md'].some((ext) =>
      existsSync(join(DOCS, `${slug}${ext}`)),
    );
  },
  repoPathExists: (path) => existsSync(join(REPO, path)),
};

describe('skills/noctcore-auth/SKILL.md', () => {
  it('passes every check', () => {
    expect(skillProblems(skill, world)).toEqual([]);
  });

  it('routes to pages and kit files that exist', () => {
    const links = skillLinks(skill);

    expect(links.pages).toContain('build/nextjs/');
    expect(links.repoPaths).toContain('examples/basic/src/routes/oauth.ts');
    expect(links.other).toEqual([]);
  });

  it('fails when a docs link points at a page that does not exist', () => {
    const broken = skill.replace(`${SITE_URL}build/nextjs/`, `${SITE_URL}build/nextjs-renamed/`);

    expect(skillProblems(broken, world)).toEqual([
      `SKILL.md: ${SITE_URL}build/nextjs-renamed/ does not exist`,
    ]);
  });

  it('fails when a kit link points at a file that does not exist', () => {
    const broken = skill.replace('src/routes/oauth.ts', 'src/routes/oauth-renamed.ts');

    expect(skillProblems(broken, world)).toEqual([
      'SKILL.md: https://github.com/noctcore/auth/tree/main/examples/basic/src/routes/oauth-renamed.ts does not exist',
    ]);
  });

  it('fails on a link to somewhere else, on a missing row and on a missing block', () => {
    const elsewhere = `${skill}\nSee https://example.com/auth.\n`;
    const noRow = skill.replace(/^\| Add OAuth .*$/mu, '');
    const noBlock = skill.replace('<!-- noctcore-auth-rules:end -->', '');

    expect(skillProblems(elsewhere, world)).toHaveLength(1);
    expect(skillProblems(noRow, world).join('\n')).toContain('no row for "Add OAuth"');
    expect(skillProblems(noBlock, world).join('\n')).toContain('rules block must sit between');
  });

  it('does not pass when there is nothing to check', () => {
    const header = skill.slice(0, skill.indexOf('## Where to read'));

    expect(skillProblems(header, world).join('\n')).toContain('fewer than 5 docs links');
  });
});

describe('the rules block in the kit READMEs', () => {
  const copies = Object.fromEntries(
    kits.map(({ directory }) => [
      `examples/${directory}/README.md`,
      read(`examples/${directory}/README.md`),
    ]),
  );

  it('lists every kit', () => {
    expect(Object.keys(copies)).toHaveLength(kits.length);
    expect(kits.length).toBeGreaterThan(0);
  });

  it('is the same text as the skill holds, in every kit', () => {
    expect(copyProblems(skill, copies)).toEqual([]);
  });

  it('fails on a copy that was edited or removed', () => {
    const block = rulesBlock(skill) ?? '';
    const edited = Object.fromEntries(
      Object.entries(copies).map(([name, text], i) => [
        name,
        i === 0
          ? text.replace('Call `createAuth` once', 'Call `createAuth` twice')
          : text.replace(block, ''),
      ]),
    );
    const problems = copyProblems(skill, edited);

    expect(problems).toHaveLength(Object.keys(copies).length);
    expect(problems[0]).toContain('differs');
    expect(problems[1]).toContain('is missing');
  });

  it('states every rule of the skill without a dash', () => {
    expect(rulesBlock(skill)).not.toMatch(/[\u2013\u2014]/u);
  });
});
